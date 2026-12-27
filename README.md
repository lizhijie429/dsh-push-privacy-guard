# dsh-push-privacy-guard

[![npm](https://img.shields.io/npm/v/dsh-push-privacy-guard.svg)](https://www.npmjs.com/package/dsh-push-privacy-guard)
[![release](https://img.shields.io/github/v/tag/lizhijie429/dsh-push-privacy-guard?label=release&logo=github)](https://github.com/lizhijie429/dsh-push-privacy-guard/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![DSH](https://img.shields.io/badge/DSH-%E2%89%A50.3.0--rc.5-6f42c1)](https://github.com/deepseek-ai/deepseek-harness)

[简体中文](README.md) | [English](README.en.md) | [项目主页](https://lizhijie429.github.io/dsh-push-privacy-guard/)

在 Agent 执行 `git commit`、`git push` 或 `gh repo sync` 之前，检查即将上传的内容；发现密钥、隐私信息或本地路径时先请求授权，避免敏感内容被提交或推送。

## 解决的问题

- API Key、Token、私钥、连接串被 Agent 顺手写进代码并提交。
- 本地绝对路径、用户名、邮箱、手机号、身份证号等隐私信息进入 Git 历史。
- 每次发现敏感内容都重复询问，缺少可管理的放行机制。
- 推送范围不清、首次推送漏扫、扫描失败时仍继续上传。

## 核心能力

- **提交/推送前检查**：覆盖暂存区、`commit -a`、pathspec、未跟踪文件、提交信息（含复用、模板与交互编辑风险）、真实推送目标/refspec、非提交 tag 对象、`--mirror` 额外引用和 `gh repo sync`。
- **首次全仓扫描**：仓库首次通过 DSH 推送时可先扫描全仓已跟踪文件，默认询问。
- **三级白名单**：全局、项目、会话三级授权；项目条目可撤销全局授权。白名单只保存掩码与 identity 哈希，不保存明文。
- **四种管理方式**：DSH 审批面板、`/privacy-guard` 命令、`privacy_guard` 工具、设置页图形界面。
- **与通用设置一致的控件布局**：标签居左，输入框、复选框和按内容收缩的下拉框共享右侧边界；多行文本域（禁用规则、自定义规则 JSON、追加忽略 glob）参照任务通知与临时文件插件采用通栏布局，标签在上、文本域占满整行，错误提示位于下方；下拉框使用 DSH 共享菜单组件，展开面板、选中勾、悬停和键盘导航与通用设置一致；分区卡片采用通用设置同款的 0.5px 细描边、填充底色、20px 圆角和 16px 内边距，行间以同款 0.5px 实线分隔。带说明的字段在标签后显示可聚焦的 ⓘ 按钮，仅在鼠标悬停、键盘聚焦或按下时以固定定位、自动夹取到视口内的浮层展示说明（如 `showInSettings` 的入口提示），不再在控件下方常驻说明行；说明文字保留在 DOM 中并由 `aria-describedby` 关联。
- **失败关闭**：扫描失败、超时、调用取消、命令识别异常、无法定位仓库、远程执行主机或审批不可用时阻止提交/推送。
- **审批策略感知**：会话为 `approval: never` 时不会把系统拒绝误记成用户拒绝；首次推送仅按本次 diff 扫描，并通过下一次模型上下文说明全仓扫描被跳过。审批渠道无法给出首次推送决定时失败关闭。
- **可热更新配置**：设置保存到当前 profile，修改后立即生效。

## 工作方式

```text
git commit / push / gh repo sync
  → 解析命令与仓库边界
  → 只读扫描暂存区、推送范围或全仓文件
  → 命中规则时请求 DSH 审批
  → 批准后放行并记录白名单；拒绝或异常则阻止
```

所有 Git 调用均为只读命令，不修改仓库、index 或远端。

## 安装

桌面端：**插件页 → 添加插件**，输入 `dsh-push-privacy-guard`。

Web / headless / 自建 profile：

```powershell
dsh plugin --profile web add dsh-push-privacy-guard
```

安装后，在 **插件** 页找到已安装的插件包，打开插件包详情并切换到 **设置** 标签页即可打开插件设置页。DSH 设置弹窗入口默认关闭（`showInSettings: false`）；如需在 **设置 → 推送隐私检查** 中出现入口，请在插件设置页勾选「在 DSH 设置弹窗中显示入口」并保存。日志默认位于 `~/.dsh/push-privacy-guard/push-privacy-guard.log`。

> 请从 npm 安装，不要把插件目录用绝对路径插入 profile patch。旧版按绝对路径安装时，先删除残留的 `- insert:` 条目，再重新安装。

## 使用

正常使用 Git 即可。插件识别到 `commit` / `push` 后自动检查，未命中时直接放行；命中时在 DSH 审批面板中显示规则、脱敏值、文件和操作范围。

设置页可查看运行状态、编辑配置、管理白名单和最近拦截。常用命令：

```text
/privacy-guard status
/privacy-guard pending
/privacy-guard allow <id前缀|last> [global|project|session]
/privacy-guard revoke <id前缀> [global|project|session]
/privacy-guard project clear
/privacy-guard scan
```

对话内也可使用 `privacy_guard` 工具查看、放行或撤销；工具写操作会再次请求 DSH 审批。

## 设置入口

插件设置页始终可以从 **插件** 页打开：进入已安装的插件包详情，切换到 **设置** 标签页即可看到完整设置页；「包含的组件」行不再提供独立的设置页入口。

**DSH 设置弹窗入口**（`showInSettings`，默认 `false`）：在插件设置页勾选「在 DSH 设置弹窗中显示入口」并保存后，**设置** 弹窗左侧导航会显示「推送隐私检查」；取消勾选并保存即可移除。修改保存后即时生效。

## 基本配置

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `enabled` | `true` | 总开关 |
| `showInSettings` | `false` | 是否在 DSH 设置弹窗左侧导航显示入口；默认关闭，开启后仍保留插件包详情「设置」标签页中的设置页 |
| `interceptCommit` | `true` | 检查 `git commit` |
| `interceptPush` | `true` | 检查 `git push` / `gh repo sync` |
| `fullScanOnFirstPush` | `ask` | 首次推送全仓扫描：`ask` / `always` / `never` |
| `unresolvedRepo` | `deny` | 无法定位仓库时：`deny` / `allow` |
| `persistentShellCommits` | `deny` | 持久 shell 无法确认仓库路径时：`deny` / `allow`（尽力扫描会话目录） |
| `approvalScope` | `global` | 批准后记住范围：`global` / `project` / `session` |
| `whitelistOnApprove` | `true` | 批准后自动写入白名单 |
| `projectWhitelistEnabled` | `true` | 启用仓库内项目白名单 |
| `projectWhitelistFile` | `.dsh/privacy-guard-whitelist.json` | 项目白名单路径，相对仓库根 |
| `extraRules` | `[]` | 追加自定义规则 |
| `ignorePaths` | 构建产物等 | 追加忽略 glob |
| `maxApprovalItems` | `20` | 审批面板最多展示条数 |
| `gitTimeoutMs` | `20000` | 单次 Git 命令超时 |

设置页现在展示全部 26 项配置：基础/审批策略/项目白名单之外，还包含 `disableRules`、`extraRules`（JSON 文本）、`ignorePaths`、三个路径字段以及全部扫描上限。`trustProjectWhitelist=false` 只忽略仓库中的放行条目，项目级撤销仍然生效；修改日志、规则或忽略路径后会立即应用到运行中的守卫。`extraRules` 为限制回溯风险，拒绝数字/命名反向引用、同一原子上的相邻量词、嵌套量词以及被重复量词包裹的选择分支，并将模式长度限制为 256 字符、量词数量限制为 8（无界量词最多 3）、有限量词组合重复上界限制为 4096；自定义规则的实际匹配在 500ms 超时的独立 worker 中执行，超时或失败会使扫描失败关闭。这些结构限制是启发式，不构成任意正则线性时间的证明。完整字段和自定义格式见包的 `lib/schema.mjs`。配置也可写在 profile patch 的 `- id: push-privacy-guard` 下。

## 识别范围

内置规则包括私钥块、AWS / GitHub / GitLab / npm / OpenAI / Slack / Google Token、JWT、Bearer Token、赋值式密码、数据库连接串、Windows / POSIX / SSH 本地绝对路径、邮箱、手机号、身份证号、内网地址等。POSIX 规则覆盖 `/Users`、`/home`、`/root`、`/opt`、`/var`、`/etc`、`/mnt`、`/srv`、`/usr`、`/data`、`/private`、`/Volumes`。审批面板、命令文本与日志只使用脱敏路径，不显示原始用户名；审批与首次推送说明中的仓库路径也会隐藏 `Users`/`home` 后的用户名段以及 `/root`。常见占位符、环境变量引用和构建产物默认忽略。

## 边界与限制

- 这是**内容泄露护栏**，不是安全边界；真正的安全边界是 DSH 沙箱和仓库权限。
- 只覆盖 DSH 工具层。人工终端、脚本内部自行发起的推送不受控。
- 会读取仓库内 `alias.<name>` 并展开普通 Git 配置别名；所有 `!` shell alias（包括 alias 链）视为不可解析的任意命令并失败关闭；动态命令拼接与无法静态证明的脚本内部行为不在覆盖范围。推送目标/refspec 中存在未解析变量、缺失别名配置或识别器异常时一律失败关闭。
- `bash` / `sh` / `zsh` 从 here-string、管道、进程替换或静态 stdin 读取的脚本会尝试提取并递归检查，无法静态提取时失败关闭；here-document、任意脚本文件内部逻辑仍需按不可信脚本看待。
- `gh repo sync` 改写的是 GitHub 远端状态，本地扫描无法证明远端将取得的内容：无本地仓库时默认拒绝；有本地仓库时也必须审批，并在审批说明中标记“远端状态未经验证”。显式设置 `unresolvedRepo: allow` 才允许无本地仓库的旧行为。
- 标签指向 blob/tree 时扫描其对象内容；显式通配 tag refspec 会先展开；`--mirror` 和自定义引用指向 annotated tag 时会读取原始对象类型，扫描 tag 对象消息及其指向。`--mirror` 还会扫描额外本地引用与 notes/远端跟踪引用。超出文件、字节或提交上限时标记扫描不完整并要求审批。
- 提交信息使用 `-C/-c/--fixup/--squash`、模板、交互编辑、`--amend --no-edit` 或 `-m $VAR` 等执行前无法确定的来源时，按不完整扫描处理并要求审批。
- DSH 0.3 的 `bash` / `pwsh` 是持久会话：守卫按 rc.5 的“仅 `command` 参数”工具形状（或旧版 description 中的 `persistent`）识别，跨调用跟踪 Set-Location / cd 与环境变量污染；对显式绝对路径或可解析的已跟踪 cwd 正常扫描，括号子 shell、管线/条件/控制块、动态变量调用以及 `GIT_DIR` / `GIT_WORK_TREE` 环境覆盖等无法证明位置的情况默认拒绝，可设 `unresolvedRepo` / `persistentShellCommits` 为 `allow` 尽力扫描。
- 远程执行主机（`exec.host`）上的 commit/push 一律拒绝。
- 规则库之外的泄露形式仍可能漏检；建议同时启用 Git 平台 secret scanning。用户 `extraRules` 的匹配在带超时的独立 worker 中执行，超时或失败会使扫描失败关闭；结构限制仍是启发式，不构成任意正则一定在线性时间内完成的证明。

## 0.8.0（2026-12-27）

- 设置页入口从插件包详情的组件行（`plugins.row.config`）迁入包详情 **设置** 标签页（`plugins.bundle.config`，key 为包名 `dsh-push-privacy-guard`）；组件直接复用现有设置页并隐藏重复的页头，避免与包详情 hero 重复。`showInSettings` 控制的 **设置** 弹窗入口（`settings.section`，order 80）与图标仍按 API 状态动态注册/移除；白名单、保存、冲突提示、撤销与校验逻辑以及 `/privacy-guard/api` 均未改变。
- 精简插件简介与设置页说明：用更短、更日常的语言说明检查范围、确认流程和设置入口。
- 完整测试 314 项通过。

## 0.7.0（2026-12-27）

- 兼容性声明更新为 `^0.3.0-rc.5 || ^0.4.0-rc.1`；补充 `npm run verify`，并在隔离的真实 DSH 0.4.0-rc.1 profile 中验证 Host 挂载、设置 API 与设置页渲染。
- 重写 bash/POSIX 与 PowerShell 词法处理，覆盖单/双引号内反斜杠、反引号续行、反斜杠续行、编码命令与嵌套包装器；未加引号的命令替换、变量与反引号保留为不可解析标记，不再拆成字面 token；`(...)`、`@(...)`、`<(...)`、`>(...)` 内脚本递归检查；Bash ANSI-C `$'...'` 解码命令名、子命令、refspec 与提交信息，无法静态解码时失败关闭；`bash`/`sh`/`zsh` 的 here-string、管道与进程替换脚本递归检查，无法静态提取时失败关闭；PowerShell `-Co`/`-ec` 等缩写、`Start-Process -FilePath/-ArgumentList`、`env -S` 与 PowerShell 赋值语句也纳入识别，`@name` 仅在 token 起始处视为 splatting；不再把引号内字面量误当成转义，也不会吞掉真实会被执行的 commit/push。
- 修复推送范围：多 refspec 不再因首个删除型 refspec 短路；解析 `--repo=<repo>`、直接 URL/路径、`branch.*.pushRemote`、`remote.pushDefault`、`push.default`（含 `matching`/`nothing`）、`remote.<name>.push`、`remote.<name>.pushurl` 与 `url.*.pushInsteadOf`；通配 tag refspec 会展开；变量目标/refspec 失败关闭；任何 Git 内建子命令都忽略同名 `-c alias.*`，add/rebase/checkout 等变异内建会把 index/worktree 变更传播到后续 commit；Git 配置 alias（含 shell alias 链）与 `gh repo sync` 目标参数进入检查，`gh repo sync` 不再静默放行。
- 扩展对象扫描：blob/tree 与注解 tag、`--mirror` 的 notes/远端跟踪/自定义引用；自定义或 mirror 引用指向 annotated tag 时读取原始对象类型并扫描 tag 消息与指向；复用/模板/交互编辑/`--amend --no-edit`/变量提交信息标记不完整并要求审批。
- 修复 Windows 等价路径的 `git add`→`commit` 关联、POSIX `/root` `/opt` 等绝对路径规则（排除非 `file://` URL 路径片段，保留 `file://` 与真实绝对路径）、审批展示路径和仓库路径脱敏；`approval: never` 首次推送通过 post-execute 向模型说明全仓扫描被跳过，无法回答首次推送问题时失败关闭。
- 识别异常、Git alias 解析失败和取消信号按失败关闭/取消处理；Git 子进程与 blob 批读响应 `exec.signal`。设置保存要求完整 `base` 快照，冲突比较与写入进入同一 `configEditor.edit` 回调；`extraRules` 增加反向引用/组合重复等结构限制，并把自定义规则匹配放入 500ms 超时的独立 worker（同一编译规则集复用 worker），超时或失败关闭；禁用后重新启用会废弃旧的持久 shell cwd，命令执行期间被禁用时也在 post-execute 使旧 cwd/env 失效。
- 完整测试 313 项通过。

## 0.6.12 修复

- 插件详情页统一改为读取包内 `README.md`：移除 locale 中的 `meta.detail`，不再只展示 `docs/DETAIL*.md` 的单张预览图。
- README 末尾新增「其他插件」标题链接，可直接跳转到 DSH 任务通知、临时文件与运行时门禁的 GitHub 仓库。
- 完整测试 265 项全部通过。

## 0.6.11 修复

- 设置页字段说明统一改为标签后的 ⓘ 小图标，仅在鼠标悬停、键盘聚焦或按下时以视口夹取的浮层展示（如「在 DSH 设置弹窗中显示入口」的说明），不再在控件下方常驻说明行；控件说明与错误由 `aria-describedby` 关联。其余字段与默认值不变。
- 完整测试 265 项全部通过。

## 0.6.10 修复

- 新增可选 DSH 设置弹窗入口 `showInSettings`（默认 `false`，插件页入口始终保留）；设置页现在展示全部 26 项配置。
- 修复 push 参数绕过：支持 last-one-wins 的 `--no-dry-run` / `--no-delete` / `--no-force-with-lease` 等否定选项，正确解析 `--branches`、`--follow-tags` 与 `push.followTags` 配置，并识别 `sudo` / `time` / `env` / `nice` / `timeout` 等命令前缀选项。
- 扩展命令检查：递归扫描 `$()`、反引号、`eval`、`xargs` 与 `find -exec/-execdir`；支持内联 `git -c alias.x=...` 展开，shell 别名（`!`）按 `shell-expansion` 失败关闭。
- 补全推送与提交扫描：覆盖全部分支、仅通过 tag 可达的提交、merge commit 冲突解决内容，以及 `git add :/`、pathspec magic 和 `--pathspec-from-file`；修复 `+++ ` 新增行误判为补丁文件头与 `git ls-tree --long` 多空格 size 解析。
- 持久 shell 识别优先使用仅含 `command` 的参数 schema，避免可配置 description 导致误判。新增真实 Git 回归；完整测试 264 项全部通过。

## 0.6.9 修复

- 持久 shell 识别不再只依赖可被 rc.5 用户配置覆盖的 `definition.description`：新增仅含 `command` 参数的工具形状识别，自定义描述后仍会跨调用跟踪 cwd 与 Git 环境变量污染。
- 修复仓库重定向与包装命令绕过：非持久 shell 下的 `GIT_DIR` / `GIT_WORK_TREE` / `--git-dir` / `--work-tree`、未解析 `cd $var`、子 shell/条件/管线 cwd 变更一律按 `unresolvedRepo` 拒绝；支持 `bash -lc` / `-euc`、PowerShell `-EncodedCommand`、`Invoke-Expression` 和紧贴式 `git -C<path>`。
- 修复 cwd 跟踪语义：bash 子 shell 不污染父目录、注释不再被当成 `cd` 参数、条件/管道/后台不持久生效、PowerShell `& $scriptBlock` 与 `try` 块内的 cwd 变更标记为未知；环境中出现 Git 重定向变量后保持 fail-closed 直到 shell 重置。
- 已在 DSH 0.3.0-rc.5 真实 headless 环境验证通过（13 项检查，0 失败，L4 场景未配置而跳过）；完整测试 252 项通过。

## 兼容性与开发

- DSH `^0.3.0-rc.5 || ^0.4.0-rc.1`，Node.js `>=24.9`。
- 零运行时依赖，仅使用 Node 内置模块；Schemastery / cosmokit 以 MIT 副本内嵌。
- 测试：`npm test`。打包检查：`npm run verify`。

## 插件市场与社区收录

- 统一插件市场索引（format 1）：<https://lizhijie429.github.io/dsh-plugins/index.json>。在 DSH **插件 → 实验性插件 → 开启「自定义插件市场」→ 发现 → 添加索引源** 订阅。
- 本项目授权 [DSH Plugin](https://dsh-plugin.org/) 收录本仓库，并在该站展示插件信息。

## License

MIT

## 其他插件

- [DSH 任务通知](https://github.com/lizhijie429/dsh-task-notifier)
- [临时文件](https://github.com/lizhijie429/dsh-root-temp-guard)
- [运行时门禁](https://github.com/lizhijie429/dsh-plugin-runtime-gate)
