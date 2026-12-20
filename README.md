# dsh-push-privacy-guard

[![npm](https://img.shields.io/npm/v/dsh-push-privacy-guard.svg)](https://www.npmjs.com/package/dsh-push-privacy-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![DSH](https://img.shields.io/badge/DSH-%E2%89%A50.3.0--rc.4-6f42c1)](https://github.com/deepseek-ai/deepseek-harness)
[![Plugin Market](https://img.shields.io/badge/DSH%20Plugin%20Market-index-brightgreen)](https://github.com/lizhijie429/dsh-push-privacy-guard/blob/main/market/index.json)

简体中文 | [English](README.en.md)

## 插件介绍

DSH（DeepSeek Harness）Host 插件：在 Agent 执行 `git commit`、`git push`（以及 `gh repo sync`）**之前**，检查即将进入 git 的内容；发现本地绝对路径、用户信息、API Key、私钥、连接串等敏感信息时，通过 DSH 原生审批请求用户一次性授权。拒绝则阻止命令，批准则放行并把本次授权写入**可管理的白名单**。

> 定位：**内容泄露护栏**，不是安全边界。它只覆盖 DSH 工具层（`pwsh` / `bash` 及其 PTC 内部调用）；DSH 0.3 起这两个工具本身就是**持久会话**（PTY 保留自己的当前目录），无法确定本次 `git` 实际运行的仓库，因此这类 commit/push 与 `terminal_send` 一样按 `persistentShellCommits` 处理（默认拒绝，可设为 `allow` 接受按会话目录估算的尽力扫描）。远程执行主机（`exec.host`）上的 commit/push 一律拒绝。不覆盖人工终端、脚本内部自行发起的推送，也不能发现规则库之外的泄露形式。

核心能力：

- **提交前检查**：扫描暂存区、`commit -a` / pathspec / `git add` 组合、未跟踪文件，以及 `-m` / `-F` / `--trailer` 提交信息。
- **推送前检查**：只读计算真正上传范围（`git -C`、多/通配 refspec、`--force`、`--all`、`--mirror`、`--delete`、`gh repo sync`），逐个提交扫描，并检查待推送提交信息与 tag 消息。
- **首次全仓扫描**：仓库第一次通过 DSH 推送时询问是否先扫描整个 `HEAD` 的已跟踪文件（`.gitignore` 天然排除）。
- **三级白名单**：全局 `~/.dsh/push-privacy-guard/whitelist.json`、仓库内项目白名单 `.dsh/privacy-guard-whitelist.json`（项目级优先，可用 `allowed:false` 撤销）、仅当前会话的内存白名单。白名单只存掩码与 identity 哈希，不存明文。
- **四种管理通道**：DSH 审批面板、`/privacy-guard` 斜杠命令、对话内 `privacy_guard` 工具、Web/桌面客户端内的图形化设置分栏（React 组件，跟随 DSH 明暗主题与界面语言）。
- **失败关闭**：识别为 commit/push 后，扫描失败、超时、git 查询失败或无法获得授权都会阻止命令；无法定位仓库、持久 shell 内无法确定 cwd、调用落在远程执行主机（`exec.host`）时默认拒绝；插件初始化失败时也会注册最小兜底拒绝 commit/push（显式 `enabled:false` 除外）。
- **审批策略感知**：读取会话审批策略（`approval.overrideOf(session)` → 部署默认 `approval.config.policy` → `ask`）。策略为 `never` 时 DSH 会在任何审批者看到请求之前就判为拒绝，插件不把这种拒绝当成“用户不同意”：首次推送的“是否全仓扫描”问题不会落盘（该仓库下次仍会询问），本次按 diff 扫描；拒绝文案（模型侧英文）与 `privacy_guard` 工具失败文案（中文）都会说明“当前会话审批被禁用”。
- **原生 DSH 配置**：导出 Cordis `Config`（Schemastery），开关/模式/上限/路径为 `.volatile()`，在设置页修改后热生效。25 个字段全部是宽松的 `Schema.any().default(...)`：拼写错误或类型不符**不会让 Loader 拒绝加载插件**，取值校验由 `lib/config.mjs` 负责——非法值回退文档默认值并写 `config.warning` 日志。零运行时依赖（仅 `node:*`，Schemastery 按 MIT 内嵌在 `vendor/`）。

工作原理：

```text
工具调用（pwsh / bash 持久会话、terminal_send、PTC 内部 bash）
  └─ tools/pre-execute（本插件，异步，prepend）
       ├─ lib/detect.mjs     解析命令：git commit / git push / gh repo sync；workdir、cd、git -C
       ├─ lib/scan.mjs       只读 git：暂存区 / 推送范围 / 全仓 tracked 文件 / 提交信息
       ├─ lib/rules.mjs      规则匹配、占位符过滤、掩码、稳定 identity
       ├─ lib/scopes.mjs     全局 / 项目 / 会话白名单与项目路径安全校验
       ├─ lib/whitelist.mjs  全局白名单（只存掩码）
       ├─ exec.host 非空      → 直接拒绝（无法检查远端仓库）
       └─ ctx.approval.request() → 用户允许 / 拒绝（approval: never 时不询问）
  └─ 放行 → 工具执行；拒绝 → 返回 {kind:'deny', reason}
```

所有 git 调用均为只读子命令（`rev-parse` / `rev-list` / `diff` / `log` / `for-each-ref` / `ls-tree` / `cat-file` / `remote`），不修改仓库、index 或远端；全仓扫描通过一次 `git cat-file --batch` 流式读取。

内置规则（V1）：

| 规则 | 说明 | 级别 |
| --- | --- | --- |
| `private-key-block` | `-----BEGIN … PRIVATE KEY-----` / PGP 私钥块 | 高 |
| `aws-access-key` | `AKIA` / `ASIA` + 16 位 | 高 |
| `github-token` | `ghp_` / `gho_` / `ghu_` / `ghs_` / `ghr_` | 高 |
| `github-fine-grained-token` | `github_pat_…` | 高 |
| `gitlab-token` | `glpat-` / `gldt-` / `glrt-` | 高 |
| `npm-token` | `npm_…` | 高 |
| `openai-key` | `sk-` / `sk-proj-` 长串 | 高 |
| `slack-token` | `xox[baprs]-…` | 高 |
| `google-api-key` | `AIza` + 35 位 | 高 |
| `jwt` | 三段 JWT | 高 |
| `bearer-token` | `Bearer <token>` | 高 |
| `assigned-secret` | `password/secret/token/api_key/... = 值`，仅当右侧是字面量：带引号，或“字母+数字”，或长度 ≥20 的混合大小写 token；`token: string`、`const token = getToken()`、`apiKey = config.apiKey`、`password = hash(input)` 等代码不报 | 高 |
| `assigned-secret-zh` | 中文 `密码/密钥/令牌/凭证` 标签，右侧取值规则同上 | 高 |
| `connection-string` | mongodb/mysql/postgres/redis/amqp/jdbc URI | 高 |
| `local-abs-path-win` | Windows 绝对路径（`C:\Users\…`） | 中 |
| `local-abs-path-unc` | UNC 共享路径（双反斜杠开头） | 中 |
| `local-home-path-posix` | `/Users/…`、`/home/…` | 中 |
| `ssh-home-path` | `~/.ssh/<文件>`、`$HOME/.ssh/<文件>`、`%USERPROFILE%\.ssh\<文件>` | 中 |
| `email` | 邮箱（过滤 example / noreply / `git@github.com` 等占位） | 中 |
| `cn-mobile` | 中国大陆手机号 | 中 |
| `cn-id-card` | 18 位身份证（校验位通过才报） | 高 |
| `internal-url` | 内网 IP / `.local`、`.internal`、`.corp` 地址 | 中 |

占位符（`${…}`、`{{…}}`、`<…>`、`your_*`、`changeme`、`process.env.*`、示例域名等）不报告；`ignorePaths` 默认忽略 lock 文件、`*.min.js`、`*.map`、`node_modules`、`dist`、`build` 等。同一行同一掩码值若已被更具体的规则命中（如 `access_key = 'AKIA…'` 同时命中 `aws-access-key`），不再重复报 `assigned-secret`。

## 安装方式

> **唯一受支持的来源是 npm 包。** 插件包自带 `dsh.bundle.patch`（`cordis.patch.yml`，行 id `push-privacy-guard`），安装后不需要任何 profile patch；也不要再用绝对路径 `insert` 插件目录——那样会在之后安装 npm 包时留下同 id 的旧行、覆盖 bundle 行，更新会停在「启用插件」阶段（见「从旧版安装方式迁移」）。

### 插件页 / 插件市场（推荐）

- **桌面端**：**插件页 → 添加插件**，输入 `dsh-push-privacy-guard`；之后的升级用该行的「更新」。
- **插件市场**：**插件 → 实验性插件 → 更多 → 启用「自定义插件市场」**，在 **插件 → 发现 → 索引源** 添加统一索引（推荐，加一次即可看到作者全部三个插件）：

  ```text
  https://lizhijie429.github.io/dsh-plugins/index.json
  ```

  只想看本插件时，也可以只添加单插件索引 `https://raw.githubusercontent.com/lizhijie429/dsh-push-privacy-guard/main/market/index.json`。搜索 “Push Privacy Guard” 安装。

### CLI（web / headless / 自建 profile）

```powershell
dsh plugin --profile web add dsh-push-privacy-guard
```

需要锁版本时用 `dsh-push-privacy-guard@<version>`。随后在插件页启用 `Push Privacy Guard` bundle，必要时重启 DSH 使 Host 代码和客户端 bundle 生效。

### 验证安装

DSH 插件页应显示 `Push Privacy Guard`；重启后可从 **设置 → 隐私检查** 打开设置分栏。日志出现 `plugin.mounted`、`settings-web.registered` 说明 Host 已加载。默认日志在用户级状态目录：`~/.dsh/push-privacy-guard/push-privacy-guard.log`（设置 `$DSH_HOME` 时随根目录变化）。

### 从旧版安装方式迁移（更新失败时先看这里）

0.4.4 及更早的文档提供过 **Git 源** 和 **绝对路径** 两种安装方式。如果这样装过：

- profile patch 里会残留一条 `id: push-privacy-guard` 的旧 `insert` 行（绝对路径），合成时排在 bundle 层之后；
- 本地目录被移动/删除，或 npm 更新替换了包目录后，该行指向的 `index.mjs` 不存在，更新会在「启用插件」阶段失败并回滚，回滚重装也会失败；
- 从 Git 源装成的依赖应改为 npm 包：先 `dsh plugin --profile <p> remove dsh-push-privacy-guard`，再 `add dsh-push-privacy-guard`。

处理：删除绝对路径的 `- insert:` 整段（要保留配置就改成 `- id: push-privacy-guard` + `config` 覆盖），再从插件页或 npm 安装/更新。自查：插件列表里该行的模块名应为 `dsh-push-privacy-guard`，出现 `file:///...` 就是还有残留。

**数据迁移**：旧版的白名单、仓库初始化状态和日志在「插件目录/state/」下，不会自动迁移。文件还在时请复制到：

- `~/.dsh/push-privacy-guard/whitelist.json`
- `~/.dsh/push-privacy-guard/repos.json`
- `~/.dsh/push-privacy-guard/push-privacy-guard.log`（可选）

否则白名单会清空，之后遇到敏感内容会重新询问一次。

### 本地开发（仅调试，不要写进 profile）

用一次性的 `--patch` 指向仓库检出，或临时把 `file:` 依赖加进一次性的测试 profile；**不要**把绝对路径行保存到任何 profile 的 `cordis.patch.yml`。正式使用一律从 npm 安装。

## DSH 兼容性

| DSH 版本 | 状态 | 说明 |
| --- | --- | --- |
| `0.3.0-rc.4` | 已验证（当前） | `engines.dsh` 起点；在真实桌面 profile（Electron 内置 Node 24.22.3）中加载，`tools/pre-execute`、`/privacy-guard` 命令、`privacy_guard` 工具、设置 API 与 `settings.section` 客户端分栏全部处于 active；完整测试通过。0.6.0 的宽松 schema、持久 shell（`bash`/`pwsh` definition 含 `persistent`）、远程执行主机（`exec.host`）、审批 `never` 与设置页「恢复默认 / revision 冲突」均由单元测试覆盖；React 设置分栏未在真实 GUI 内重新截图 |
| `0.3.0-rc.1` | 已验证（静态核对） | 逐项核对 `tools/pre-execute`、`PreToolDecision`、`ToolExecution`、审批、命令、`WebRoute.handler`/`Peer`、`workingDirectory.get`、`loader/volatile-update`、`settings.section`；rc.1→rc.4 的四份 upgrade guide 只涉及 CUA 与 Chat 预设，与本插件无交集。0.6.0 新增行为在 rc.4 上验证，rc.1–rc.3 未逐版运行 |
| `0.2.2-rc.1` ~ `0.2.2-rc.5` | 仅 0.5.x 支持 | 0.6.0 的 `engines.dsh` 起点为 `^0.3.0-rc.4`，不再声明 0.2.x；仍在使用 0.2.x 的 profile 请停留在 0.5.3 |
| `0.2.3-alpha.3` / `0.2.3-alpha.4` | 仅 0.5.x 支持 | 同上；当时按 0.2.3 upgrade guide 与解包后的包源码做过静态核对 |

`engines.dsh` 声明为 `^0.3.0-rc.4`：接受 `0.3.0-rc.4`、`0.3.0` 正式版及其后补丁版（`0.3.x`），拒绝未验证的 `0.4.0-rc.1`。0.2.x 的工具语义（是否持久会话、是否有 `exec.host`）未再验证，因此不再纳入兼容范围。

兼容点：

- **Node**：`engines.node` 为 `>=24.9`；插件仍只使用 `node:*` 内置模块，实际运行在 DSH 自带运行时中（桌面版实测 `node 24.22.3`）。
- **Tool registry**：使用 `ctx.tools.register(tool)`；未使用 0.2.3 移除的 `register(tool, { when })`。
- **Bundle row**：`cordis.patch.yml` 行使用包自身名称，不依赖 0.2.3-alpha.2 改动的 profile 同名包覆盖行为。
- **Client**：React 19 兼容（仅使用 `React.createElement`）；`useTheme`、响应式和文档标准 props 由宿主注入，插件组件不自行构造。
- **拦截决策**：拒绝时返回 `PreToolDecision` 的 `{ kind: 'deny', reason, info }`，其中 `info` 为 `PrivacyGuardError` / `PRIVACY_GUARD_BLOCKED`，宿主据此在 `tool/result` 与会话日志里记录稳定的错误标识；旧版本只读取 `kind` 与 `reason`，多余的 `info` 被忽略。
- **审批**：调用 `ctx.approval.request({ agent, toolName, callId, reason, displayReason, signal })`；`displayReason` 使用宿主约定的 `{ en, zh, ... }` 本地化结构，`reason` 仍是审计文本，两者都不含命中的原始值。审批只在 `tools/pre-execute` 期间发起，此时会话必然处于未结束的轮次内，满足 0.3.0 对开放轮次的要求。
- **WebServer**：0.3.0 的 `WebRoute.handler` 在准入后额外收到 WebServer 已选定的 `Peer`；设置 API 优先采信该 `Peer`，不再重复校验凭据。0.2.x 不传 `Peer`，此时仍由处理函数内的 `connection.admit()` 完成 Host/Origin 栅栏与浏览器凭据校验。两条路径都失败关闭：既无 `Peer` 又无 `connection` 服务时不返回任何数据。
- **回环判定**：设置 API 仅在 `webServer.host` 为回环地址时注册，判定语义与宿主 `isLoopbackHost()` 一致——`127.0.0.0/8`、`::1`（含 `0:0:0:0:0:0:0:1`、`::0.0.0.1` 等写法）以及 IPv4-mapped 形式（如 `::ffff:127.0.0.1`），可带 `%zone`；`0.0.0.0`、`::` 等非回环绑定直接跳过。
- **命令**：`ctx.commands.register({ name, description, input, handler })` 的 `handler` 返回 `{ kind: 'success' | 'error', text }`，与 0.3.0 的 `CommandResult` 一致。
- **Schemastery**：vendored 副本与宿主同版本（schemastery `3.20.1` / cosmokit `1.10.1`，实现 `~standard`），0.3.0 的 `Config.listConfigs` 能把 schema 投影成完整表单（`status: "schema"`，无 `limitations`）；`volatile` 字段沿用 `loader/volatile-update` 热更新。
- **持久 shell**：0.3.0-rc.4 中 `bash`（`@deepseek-ai/dsh-tool-bash-persistent`）与 `pwsh`（`@deepseek-ai/dsh-tool-pwsh-persistent`）的 definition 描述含 “persistent”，PTY 保留自己的当前目录。插件按 `exec.definition.description` 识别（大小写不敏感），与 `terminal_send` / `bash_persistent` / `pwsh_persistent` 旧名一视同仁，按 `persistentShellCommits` 处理。
- **执行主机**：`ToolExecution.host` 非空表示本次调用在非本机执行；插件对识别出的 commit/push 直接拒绝（日志 `deny reason=remote-host`），不尝试扫描远端仓库。
- **宽松 schema 的投影**：25 个字段均为 `Schema.any().default(...)` 且保留 `.volatile()`，`Config.listConfigs` 会把这些字段投影为 any（设置页使用插件自带的 React 分栏，不依赖该投影的类型信息）。

## 拦截与审批场景

插件在以下场景向 DSH 审批面板发起“批准/拒绝”，或直接阻止命令：

| 场景 | 行为 |
| --- | --- |
| `git commit` | 扫描暂存区；同名命令先 `git add`、commit 带 pathspec / `-i` / `--include`、`commit -a` 时补扫工作区与未跟踪文件；同时扫描 `-m` / `-F` / `--trailer` 消息。 |
| 同一条命令先写文件再提交 | `Set-Content` / `echo >` / `Out-File` / `cp` / `npm` / `node` / `git checkout` 等会创建或还原文件的步骤之后紧跟 commit：扫描时这些内容尚不存在，按“扫描不完整”处理并要求审批。 |
| `git push` | 计算实际上传提交/对象范围，按提交扫描 diff、提交信息与 tag 对象消息；支持 remote、通配 refspec、`--force`、`--all`、`--mirror`、`--delete`。 |
| `gh repo sync` | 若本地有仓库则按 push 范围扫描；无本地仓库时放行（无可扫描内容）。 |
| 首次推送 | 仓库首次通过 DSH 推送时询问一次“是否先全仓扫描”；批准则额外扫描 `HEAD` 的全部已跟踪文件。审批策略为 `never` 时不询问、也不记录该仓库（下次仍会询问），本次只按 diff 扫描。 |
| `git push --dry-run` / `-n` | 不上传内容，直接放行。 |
| 扫描不完整 | 动态提交信息（`-F -`、命令替换）、超大文件、超限等无法完整扫描时，按配置要求审批（默认要求）。 |
| 无法定位仓库 | `cd $repo`、`GIT_DIR`、非仓库目录等：默认拒绝，可改用 `git -C` / `workdir` 或设 `unresolvedRepo: allow`。 |
| 持久 shell | DSH 0.3 的 `bash` / `pwsh` 是持久会话（definition 含 `persistent`），`terminal_send` 同理，都无法确定真实 cwd：commit/push 默认拒绝，可设 `persistentShellCommits: allow` 接受按会话目录估算的尽力扫描。 |
| 远程执行主机 | 调用带 `exec.host`（非本机）时无法检查目标机器上的仓库：直接拒绝，日志 `deny reason=remote-host`。 |
| 无审批通道 | 审批不可用时 fail-closed：命中即拒绝。会话策略为 `never` 时面板不会出现请求，拒绝文案会说明“当前会话审批被禁用（approval: never）”并提示切换审批预设或手工维护白名单文件。 |

一次典型授权：命中未白名单项 → 审批面板列出规则/掩码/文件/identity → 批准则本次放行并按 `approvalScope` 写入全局/项目/会话白名单；拒绝/取消则阻止命令。端到端验证（需审批策略 `ask`）：

1. 临时仓库 `git add` 包含假 `sk-…` 的文件 → `git commit` 弹审批；批准后提交成功，`whitelist.json` 增加条目；再次提交同类内容不再询问。
2. 换一个新假密钥 → 拒绝 → 命令被阻止。
3. 首次 `git push` → 弹「是否全仓扫描」；拒绝后只检查本次推送，`~/.dsh/push-privacy-guard/repos.json` 记录该仓库。

## 配置参考

配置通过 `cordis.patch.yml` 的 `config:` 块或 DSH 插件设置表单修改。`lib/schema.mjs` 只做**宽松校验**（全部字段 `Schema.any().default(...)`），Loader 不会因为拼写错误拒绝加载插件（否则等于整个隐私守卫缺席）；真正的取值校验与回退在 `lib/config.mjs`：非法枚举/类型/数值回退到文档默认值，并在插件日志写 `config.warning <字段> …`（同时经 `ctx.logger.warn` 输出一份）。

### 三级白名单

| 作用域 | 存储位置 | 生效范围 |
| --- | --- | --- |
| `global` | `~/.dsh/push-privacy-guard/whitelist.json` | 当前用户所有仓库 |
| `project` | 仓库内 `.dsh/privacy-guard-whitelist.json`（`projectWhitelistFile` 可改） | 仅该仓库；**项目级优先**：项目条目 `allowed:false` 撤销全局/会话授权 |
| `session` | 进程内存（按 session id） | 仅当前会话；DSH 重启/插件重载后失效 |

有效白名单 = 全局 ∪ 项目允许 ∪ 会话允许 − 项目撤销。项目文件必须位于仓库根内，符号链接或 `..` 越界会被忽略并记录警告；项目文件只含哈希/掩码，可提交共享，不想共享就把 `.dsh/` 加入 `.gitignore`。

项目白名单示例：

```json
{
  "version": 1,
  "entries": [
    { "id": "a1b2c3d4e5f60718", "rule": "email", "label": "邮箱地址", "masked": "z***@x.cn", "source": "project", "allowed": true },
    { "id": "0123456789abcdef", "rule": "openai-key", "label": "OpenAI API Key", "masked": "sk-a…34", "allowed": false }
  ]
}
```

身份 = `sha256(规则 id + 命中值)` 截断 16 位；同一敏感值跨文件/仓库只需授权一次。白名单文件可手改，下一次检查立即生效；损坏文件按空白名单处理并写日志。仓库初始化状态在 `~/.dsh/push-privacy-guard/repos.json`。

### 配置字段

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `enabled` | `true` | 总开关 |
| `interceptCommit` | `true` | 检查 `git commit` |
| `interceptPush` | `true` | 检查 `git push` / `gh repo sync` |
| `fullScanOnFirstPush` | `ask` | `ask` / `always` / `never` |
| `unresolvedRepo` | `deny` | 无法定位仓库时：`deny` / `allow` |
| `persistentShellCommits` | `deny` | 持久 shell（0.3 的 `bash`/`pwsh` 与 `terminal_send`）内的 commit/push：`deny` / `allow` |
| `whitelistOnApprove` | `true` | 审批通过后自动写入白名单 |
| `requireApprovalOnIncompleteScan` | `true` | 扫描不完整时要求审批 |
| `approvalScope` | `global` | 审批后写入范围：`global` / `project` / `session` |
| `projectWhitelistFile` | `.dsh/privacy-guard-whitelist.json` | 项目白名单文件（相对仓库根） |
| `projectWhitelistEnabled` | `true` | 是否启用项目级白名单 |
| `trustProjectWhitelist` | `true` | 是否信任仓库自带的放行条目；关闭后只应用项目撤销 |
| `disableRules` | `[]` | 禁用的内置规则 id |
| `extraRules` | `[]` | 自定义规则 `{id,label,pattern,flags,severity,mask,capture,precheck}`；`precheck` 是大小写不敏感的字面量子串预检（先判断行内是否可能出现该规则，再跑正则），0.6.0 起生效（此前被丢弃） |
| `ignorePaths` | lock 文件/构建产物 | 追加忽略 glob |
| `whitelistFile` | `<状态目录>/whitelist.json` | 全局白名单（默认 `~/.dsh/push-privacy-guard/whitelist.json`，设置 `$DSH_HOME` 时随根目录变化）；相对路径按状态目录解析，也可写绝对路径 |
| `repoStateFile` | `<状态目录>/repos.json` | 仓库初始化状态（默认 `~/.dsh/push-privacy-guard/repos.json`） |
| `logFile` | `<状态目录>/push-privacy-guard.log` | 日志；挂载时 >5MB 轮转一次 |
| `maxTotalBytes` | 20 MiB | 单次扫描/ diff 总字节上限 |
| `maxFileBytes` | 1 MiB | 全仓/未跟踪单文件上限；跳过会标记不完整（默认需审批） |
| `maxFiles` | 5000 | 全仓扫描文件数上限 |
| `maxCommits` | 100 | 多分支/mirror 推送提交与提交信息上限 |
| `maxFindings` | 200 | 单次扫描命中上限 |
| `maxApprovalItems` | 20 | 审批面板最多展示条数 |
| `gitTimeoutMs` | 20000 | 单条 git 命令超时（毫秒） |

### 管理命令与工具

`/privacy-guard`（Web UI 命令面板，用户专属，不会变成模型消息）：

```text
/privacy-guard list
/privacy-guard pending
/privacy-guard allow <id前缀|last> [global|project|session]
/privacy-guard revoke <id前缀> [global|project|session]
/privacy-guard session [list|allow <id|last>|revoke <id>|clear]
/privacy-guard project [list|allow <id|last>|revoke <id>|clear]
/privacy-guard remove <id前缀>
/privacy-guard clear confirm
/privacy-guard status
/privacy-guard repos
/privacy-guard reset <路径子串|all>
/privacy-guard scan
/privacy-guard help
```

对话内 `privacy_guard` 工具（模型调用）：`pending` / `list` / `status` / `allow` / `revoke`，参数 `scope: session|project|global`、`target: <id前缀|last>`。`allow/revoke` 只接受最近 `pending` 中的条目，且每次写操作都会再次弹 DSH 审批；审批不可用/被拒时失败关闭，模型无法静默自我授权。

## 通知通道（审批与管理入口）

插件通过以下通道与用户交互，均只展示掩码/哈希：

1. **DSH 审批面板**（主通道）：guard 与 `privacy_guard` 工具调用 `ctx.approval.request()`；面板显示规则、掩码、文件、identity（工具审批）或命中清单（guard 审批），批准/拒绝/取消决定命令是否放行。会话策略 `never` 时一律失败关闭。
2. **`/privacy-guard` 命令**：用户专属，适合快速查看 `pending`、放行/撤销、清空、扫描与仓库初始化管理；命令不产生模型消息。
3. **`privacy_guard` 工具**：在对话中让助手完成放行/撤销；写操作强制二次审批，适合“把最近这条放行到本项目”的自然语言流程。
4. **图形化设置分栏**：DSH 客户端（Web GUI / 桌面客户端）**设置 → 隐私检查**。页面是注册进 `settings.section` 的 React 组件（不经过 iframe），提供运行状态、可热更新的插件配置（逐字段校验、未保存提示、「放弃修改」与「恢复默认」）、最近拦截一键放行、全局/项目白名单增删清空；项目区域输入仓库路径后管理项目文件。页面是宿主 UI 的一部分，跟随 DSH 的明暗主题与界面语言。
5. **手动编辑文件**：`~/.dsh/push-privacy-guard/whitelist.json`、项目白名单文件可手工维护（只支持掩码/identity），修改后立即生效；项目路径必须位于仓库根内。

设置 API 先经过宿主连接认证（0.3.0+ 由 WebServer 准入并传入 `Peer`；0.2.x 由处理函数调用 `connection.admit()`，Host/Origin 栅栏 + 签名浏览器/API cookie）：未认证请求直接返回 401。页面是同源 React 组件，每个请求额外携带自定义头 `x-privacy-guard: 1`，跨站表单或导航无法伪造，写操作还会再校验 `Origin`。路由仅当 Host `webServer` 绑定回环地址时注册；接口不返回明文。

配置保存经 DSH `configEditor` 写入 profile，`volatile` 字段热生效：

- **revision 校验**：保存请求同时携带页面读取到的字段快照 `base`；若当前 live config 任一字段与 `base` 不同（其他窗口、其他进程或手工改过 `cordis.patch.yml`），接口返回 `409 {ok:false, error:'conflict', fields, values}` 且不写入。页面随后重读状态、保留用户草稿，并提示“配置已在别处修改，已刷新，请重新确认”。
- **恢复默认**：「恢复默认」按钮（带 confirm）调用 `reset-config`，Host 侧执行 `configEditor.edit(entry, (current, inherited) => ({ ...inherited }))`；`dsh-config-editor` 在返回值与继承值深度相等时会删除该 profile 的 `config` 覆盖项（实现见其 `replaceConfig`），因此效果是回到继承值/默认值而不是写入一份默认值。

会话级放行因页面无会话上下文，仍在命令/对话中完成。

## 已知限制

- **不覆盖 DSH 之外的操作**：人工终端推送、脚本内部 `git push`、其他机器上的推送不会经过插件。
- **只检查即将进入 git 的内容**：未暂存/未跟踪且不会被提交的内容不扫描；push 范围仅基于本地 git 数据估算，不访问网络。
- **命令文本解析有限**：只解析一层 `bash -c` / `pwsh -Command`；变量拼接、别名、`node deploy.mjs` 等间接执行无法识别。
- **同一条命令内的“先写后提交”只能失败关闭**：检查发生在命令执行之前，`Set-Content`/`node build.mjs`/`git checkout` 等步骤产生的文件在扫描时还不存在，插件因此把这类 commit 标记为扫描不完整并要求审批（`requireApprovalOnIncompleteScan: true` 时）。想让扫描真正覆盖内容，请拆成两步：先写文件，再在独立调用里 commit。写到这些步骤之后（而不是之前）的 writer 不影响已扫描的提交。
- **持久 shell 默认拒绝**：`terminal_send` 与 DSH 0.3 的 `bash` / `pwsh`（definition 描述含 `persistent`）都是持久会话，无法获知真实 cwd；需要时设 `persistentShellCommits: allow`（按 `ctx.workingDirectory` 的会话目录尽力扫描，自担风险）。
- **远程执行主机不检查**：调用带 `exec.host` 时插件无法读取目标机器上的仓库，一律拒绝；请在本地主机执行 commit/push。
- **仓库定位失败默认拒绝**：`cd $repo`、`GIT_DIR`、非仓库目录等；用 `git -C <绝对路径>` / `workdir`，或设 `unresolvedRepo: allow`。
- **force push / mirror**：已覆盖多/通配 refspec 与 tag 对象；被强制覆盖的远端旧历史、`--mirror` 删除的远端 ref 不重扫。
- **首次全仓扫描只看 `HEAD` 已跟踪文件**：历史提交中已删除的敏感信息不会重新发现；超过 `maxFileBytes` 的文件跳过并标记不完整（默认要求审批）。
- **`git commit -C/-c/--fixup` 复用的旧提交信息**在 commit 阶段不重扫（push 通常兜底；`interceptPush:false` 时属残余风险）。
- **规则库不是万能**：高熵字符串、自定义内部格式、二进制内容可能漏报；规则可配置，但任何正则方案都存在误报/漏报。
- **`assigned-secret` 是启发式**：只有“右侧带引号”、或“字母+数字”、或“长度 ≥20 的混合大小写 token”才算字面量；`password: my-super-secret-value` 这类未加引号、全小写且不含数字的低熵值可能漏报（加引号后不受影响）。宁可保留引号字面量的检出，也不放宽到把 `token: string`、`getToken()`、`config.apiKey` 当成密钥。
- **白名单文件是信任边界**：能写全局/项目白名单文件或直接调用审批服务的主体（Full access 模型、其他插件、把 state 指到 workspace 的配置）可以预置条目实现“自我授权”；请把 state 放在用户目录并限制写权限。项目白名单默认信任仓库自带的 `allowed:true` 条目，可用 `trustProjectWhitelist:false` 忽略。
- **宽松 schema 的代价**：字段拼写/类型错误不再阻止插件加载，而是回退默认值并写 `config.warning`；不关注日志时，配置错误会被静默纠正为默认行为。
- **状态文件位置**：`whitelistFile`、`repoStateFile`、`logFile` 默认位于用户级状态目录 `~/.dsh/push-privacy-guard/`（设置 `$DSH_HOME` 时随根目录变化），不再放在插件包内，因此升级/重装 npm 包不会清空白名单、首推记录和日志。三者仍可显式指向其他稳定目录；不要把 state 指到 workspace 或插件包目录。
- **会话级放行仅内存**：DSH 重启/插件重载后失效；宿主无法提供稳定 session id 时会话操作失败关闭，不会退回共享桶。
- **多进程并发写白名单**：全局/项目白名单只在单进程内串行；同时运行多个 DSH 进程可能相互覆盖。
- **不清理仓库**：插件只负责阻止/放行，不会删除已提交的敏感信息或改写历史。
- **图形化设置分栏**：设置 API 仅在 Host `webServer` 绑定回环地址（`127.0.0.0/8`、`::1` 及 `::ffff:127.0.0.1` 等 mapped 形式）时注册；非回环绑定会跳过（避免 LAN 暴露），此时设置页会直接提示「当前部署未开放本插件的设置接口（仅回环地址可用）」而不是泛化的加载错误。API 先采信 WebServer 已准入的 `Peer`（0.3.0+，不再重复校验凭据），旧版本改用宿主 `connection.admit()` 完成同样校验；未认证请求返回 401。若客户端 bundle 未加载，重启 DSH 或使用命令/对话。
- **i18n 与测试**：设置分栏已接入 DSH locale（中/英）；命令/工具回复仍为中文硬编码，guard 的模型侧拒绝文案为英文。CI 只覆盖 Node 单元/集成测试，未在真实 DSH 进程内自动化验证审批 UI；vendored Schemastery/cosmokit 与宿主同版本（`3.20.1` / `1.10.1`，仅 schemastery 的 cosmokit import 改指向 `vendor/cosmokit`）。

## 发布与索引维护

插件市场索引（`market/index.json`）由脚本从 **npm registry** 生成，是「registry 驱动」的：脚本读取已发布版本的 packument，列出所有声明了 `dsh.bundle` 的未废弃版本及其 `engines.dsh`，index 本身安装的是 npm 包。

发布顺序固定，**不要手改 `market/index.json`**：

```powershell
npm publish                 # 先发布到 registry
npm run market:index        # 再从 registry 重新生成 market/index.json
git add market && git commit -m "chore: refresh market index"
```

反向顺序不安全：脚本会拒绝把 registry 上不存在的 `package.json` 版本写进索引（除非显式设置 `MARKET_INDEX_ALLOW_UNPUBLISHED=1`）。`market/icon.svg` 同样由该脚本复制，请一并提交。

## 变更记录

### 0.6.0

- **修复**（P1）`assigned-secret` / `assigned-secret-zh` 误报：`token: string`、`const token = getToken()`、`apiKey = config.apiKey`、`password = hash(input)`、`clientSecret = req.headers.authorization` 不再产生命中；真实字面量（带引号、字母+数字、长混合大小写 token）仍会命中；同一行已被更具体规则命中的掩码值不再重复报告。
- **修复**（P1）审批策略 `never` 下首次推送的「是否全仓扫描」不再被永久降级：不询问、不写 `repos.json`，本次按 diff 扫描，策略恢复为 `ask` 后该仓库仍会重新询问。
- **改进**（P2）`lib/schema.mjs` 全部 25 个字段改为宽松 `Schema.any().default(...)`（保留 `.volatile()` 与描述），Loader 不再因配置拼写错误拒绝加载插件，回退与 warning 交给 `lib/config.mjs`。
- **改进**（P2）识别 DSH 0.3 的持久 shell：`bash` / `pwsh` 的 definition 描述含 `persistent` 时按 `persistentShellCommits` 处理（保留 `terminal_send` 与旧名兼容）。
- **改进**（P2）`extraRules[].precheck` 不再被丢弃（字符串字面量预检生效，非法类型丢弃并 warning）。
- **改进**（P2）设置页：保存带 revision 快照，其他写入者改动后返回 409 `conflict` 并提示重新确认（不覆盖草稿）；新增「恢复默认」按钮，经 `configEditor.edit(entry, (current, inherited) => ({ ...inherited }))` 删除本 profile 的覆盖项。
- **改进**（P2）非回环部署的设置页显示「当前部署未开放本插件的设置接口（仅回环地址可用）」中英提示，而不是泛化错误。
- **改进**（P2）远程执行主机（`exec.host`）上的 commit/push fail-closed 拒绝，日志 `deny reason=remote-host`。
- **改进**（P2）`approval: never` 时拒绝文案与 `privacy_guard` 工具失败文案说明“当前会话审批被禁用，无法在面板中放行”。
- **改进**（P3）设置导航注册 `settings.section.icon`（与分栏同 id），使用插件 `icon.svg` 的盾牌图形，并随激活态调整不透明度。
- **兼容性**：`engines.dsh` 改为 `^0.3.0-rc.4`，`engines.node` 改为 `>=24.9`；0.2.x 用户请停留在 0.5.3。

## 社区与市场

本插件已收录或可安装于以下社区索引：

- [DSH Plugin Hub](https://dsh-plugin.org/plugins/lizhijie429/dsh-push-privacy-guard)
- [Open Plugin Market](https://dshopen.org/zh/plugins/dsh-push-privacy-guard/)
- [dsh.so](https://www.dsh.so/artifact/dsh-push-privacy-guard/)
- [awesome-dsh-plugin](https://awesome-dsh-plugin.com/p/lizhijie429/dsh-push-privacy-guard/)
- [npm](https://www.npmjs.com/package/dsh-push-privacy-guard)

> This project authorizes [DSH Plugin](https://dsh-plugin.org/) to list this repository and display its plugin information.

## License

MIT，见 [LICENSE](LICENSE)。

`vendor/schemastery` 与 `vendor/cosmokit` 内嵌自 DeepSeek Harness 运行时的 `@deepseek-ai/schemastery` / `@deepseek-ai/cosmokit`（MIT，许可证随目录保留），用于让按绝对路径挂载的外部插件也能声明 DSH 原生 `Config` schema。
