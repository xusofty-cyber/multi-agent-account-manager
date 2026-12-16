# Project AGENTS.md

## 继承与定位

- 本文件是当前项目的根指令文件，补充 [Global AGENTS.md] 的通用底线，提供本项目专有的工程上下文。
- 采用**渐进式披露（Progressive Disclosure）**架构，本项目的高频红线与命令在此维护，细粒度规则存放于 `.agents/rules/`，Agent 仅在需要时按需查阅。

## 项目概览

- **项目名称**：`multi-agent-account-manager`（产品名「叠号」，当前版本 0.7.0）
- **业务定位**：多 AI Agent（Muse / Hark / Cue / 小豆等）多账号管理桌面与移动客户端，支持账号隔离、保活、代理池、群聊与跨端加密同步。
- **核心维护者**：上游 `ldjx7`；本地个性化分支由本机使用者维护。
- **代码仓库与默认分支**：上游 `https://github.com/ldjx7/multi-agent-account-manager`（remote `origin`，默认分支 `main`）。本地个性化开发分支 `codex/cue-local-customizations`，**只提交不推送**，与上游差异见 `PROJECT_CONTEXT.md`「六、本地分支与上游差异」。

## 常用开发命令（CLI 上下文）

> 工作目录：仓库根。长日志重定向到 `$env:TEMP`，只回传关键行。

```powershell
# 1. 依赖
npm ci

# 2. 开发与构建
npm run tauri -- dev                                   # 本地调试（Rust 改动会热重启）
npm run build                                          # 前端：tsc && vite build
npm run tauri -- build *> "$env:TEMP/maam-build.log"   # 正式打包（约 10 分钟）

# 3. 测试与检查
cargo test --manifest-path src-tauri/Cargo.toml --lib  # Rust 单测（当前 136 个）
cargo check --manifest-path src-tauri/Cargo.toml --all-targets
npx tsc --noEmit                                       # TS 类型检查

# 4. 格式化：不要运行全仓库 cargo fmt（上游未按 rustfmt 默认格式组织，会造成全量 diff）
```

打包产物：`src-tauri/target/release/multi-agent-account-manager.exe`、`src-tauri/target/release/bundle/nsis/叠号_<version>_x64-setup.exe`。

## 技术栈与运行环境

| 类别 | 技术选型与版本 | 补充说明 |
|---|---|---|
| **语言 & 运行时** | TypeScript 5.7 / Rust | 前端以 `src/main.ts` 为主 |
| **包管理器 / 构建工具** | npm + Vite 6 / Cargo | Tauri CLI 通过 `npm run tauri` |
| **核心框架** | Tauri 2（`tauri-runtime =2.12.3`、`wry =0.57.2`）、WebView2 | Android(Kotlin) / iOS(Swift) 壳 |
| **持久层 & 存储** | 本地 JSON store（`src-tauri/src/storage.rs`）+ 前端 `localStorage` | 本地特色设置存 `localStorage`，不参与云同步 |
| **CI/CD 配置** | `.github/workflows/release.yml`、`sync-server-docker.yml` | 属上游，本地分支不改 |

## 架构核心红线

1. **单向分层依赖**：上层调用下层，底层严禁反向引用上层业务，严禁模块间循环依赖。
2. **统一异常流**：业务错误必须抛出统一封装的业务异常，严禁静默吞掉异常；异步必须包含错误捕获。
3. **配置隔离**：所有配置通过统一环境变量/配置模块读取，严禁深层硬编码或直接读取原生 env。
4. **日志脱敏**：任何打印到控制台或日志的敏感字段（PII、Token、密码）必须掩码脱敏。
5. **风险分级**：按 `.agents/rules/security-boundary.md` 区分提醒、告知与必须授权的操作；文件数量本身不构成确认门槛。
6. **Git 安全**：见 Global AGENTS.md「授权边界与 Git 安全铁律」。

## 研发全生命周期角色协同与工件流转（Lifecycle & Phase Gates）

本工程遵循环环相扣的研发生命周期闭环，开发、需求变更与缺陷修复必须依序流转，严禁越级操作：

| 研发阶段 | 核心角色 | 阶段职责与产出工件 | 关联规则与技能 (Skills) | 准出门禁 (Exit Gate) |
|---|---|---|---|---|
| **1. 需求分析** | 🎯 **PM (产品经理)** | 需求梳理、用户故事、PRD 与验收标准 | `brainstorming`, `engineering-docs` (PRD), `openspec` | 验收标准清晰，业务目标与边界无歧义 |
| **2. 架构设计** | 🏗️ **Architect (架构师)** | 技术方案设计、架构图、选型与风险评估 (HLD/LLD) | `option-review`, `codegraph`, `engineering-docs` (HLD/LLD) | 方案经多维评审，无单向门风险与架构债务 |
| **3. 编码实现** | 💻 **Developer (程序员)** | 业务代码实现、单元测试、局部代码优化 | `test-driven-development`, `ponytail`, `writing-plans` | 测试先行（红绿循环），最小清晰实现 |
| **4. 代码审查** | 🔍 **Reviewer (审查员)** | 确定性审查报告、安全审计、修改清单 | `open-code-review`, `requesting-code-review` | 行号锚定，Critical / High 缺陷零残留 |
| **5. 测试验证** | 🧪 **QA (测试工程师)** | 测试用例设计、边界验证、Bug 复测与验证报告 | `verification-before-completion`, `systematic-debugging` | 跑通测试套件，提供客观真实运行证据 |
| **6. 交付归档** | 📦 **Release Team** | 活体文档与追溯同步、版本标记、变更归档 | `living-documentation`, `finishing-a-development-branch`, `comet-archive` | 代码与活体文档双向追溯同步 |

> 专家团队评审规范见 Global AGENTS.md「专家团队评审法定席位」章节。

## 子级规则与工程技能调度矩阵（按需查阅与唤醒）

为避免上下文单次加载膨胀，以下细粒度规约与专业技能存放在 `.agents/rules/` 与 `.agents/skills/`，相关场景按需查阅或调用；需要外部 CLI / MCP 的技能仅在其已安装并配置后可运行：

| 研发场景 | 绑定规则 / 技能 | 唤醒语法与触发动作 | 预期行为规范 |
|---|---|---|---|
| **分支流转 / 提交 / 推送** | `git-workflow.md` | 涉及任何 `git commit` / `git push` / 分支切换 | 严格在临时分支提交；禁止 `git add .`；触碰共享远端必须明确授权；禁 force push |
| **高危操作 / 核心结构变更** | `security-boundary.md` | 触发规则定义的授权门槛 | 按风险等级说明影响；仅明确要求授权的操作暂停等待 |
| **复杂需求 / 架构改造** | `engineering-spec.md` + 可选 `comet` / `openspec` 工作流 | 用户指定工作流或项目已配置该工作流 | 遵守所选工具当前版本的流程与状态文件；未配置时按任务需要规划，不假定自动守卫 |
| **代码依赖 / 找符号引用** | `token-discipline.md` + 可选 `codegraph` | CodeGraph MCP 可用时进行语义探索；否则用限定范围的 `rg` | CodeGraph CLI/MCP 未安装配置时，不假设可调用；搜索范围应与问题相关 |
| **功能实现 / 编码阶段** | `engineering-spec.md` + `ponytail` + `test-driven-development` | 按需查阅已部署的 Skill；测试按任务风险和项目要求执行 | 先理解现有实现，再选最小正确方案；遵循适用的 Ponytail 阶梯验证 |
| **复杂 Bug / 偶现排障** | `engineering-spec.md` + `systematic-debugging` | 粘贴完整报错 Trace | 严禁创可贴盲修；必须先收集证据、建立假设、定位根因再写修复 |
| **超长输出 / 测试跑批** | `token-discipline.md` + 可选 `rtk` | RTK Hook 已配置时由其改写支持的命令；否则使用 CLI 原生精简参数 | 不假定命令会被自动改写；必要时将长日志保存在本地并只汇报相关摘要 |
| **Token 告急 / 精简输出** | `Global AGENTS.md` + 可选 `caveman` | 宿主工具支持并加载该 Skill 时按需启用 | 精简表达但保留安全说明、必要上下文和技术准确性 |
| **文档创建 / 架构与追溯同步** | `engineering-spec.md` + 可选 `living-documentation` | `/living-documentation` / 需求架构与详细参考归档 | 依据 L0/L1/L2 阈值同步六阶文档，维护 Frontmatter 代码与文档双向追溯引用 |
| **正式研发文档 / 模板化输出** | `engineering-docs` | 写 PRD/SRS/HLD/LLD/测试计划等正式文档时 | 按 31→15 决策树选用模板，遵循 rendering-spec.md 格式规范（标题字号/字体/段落） |
| **代码评审 / 合并前质量门禁** | `open-code-review` + `requesting-code-review` | 完成功能或合并前 | 规则先行、行号锚定、全量覆盖；`ocr` CLI 已装走 Tier A 委托，否则走 Tier B 方法论 |

---

## 动态记忆与任务追踪

- **会话启动**：在文件存在且与任务相关时，查阅 `PROJECT_CONTEXT.md` 与 `SESSION_STATE.md`；核实会影响当前工作的分支、状态、配置和实现事实。
- **项目长期记忆**：`PROJECT_CONTEXT.md` 记录经验证且跨任务有用的架构事实、硬约束、技术决策及其理由。它是项目摘要与导航入口，不取代代码、配置或正式设计文档；尽量附上来源路径或决策记录。
- **会话断点**：在有意义的任务/会话边界更新 `SESSION_STATE.md`，记录已完成工作、实际验证证据、未完成步骤和仍有效的环境风险。新会话开始时核实其内容，并删除已过期的断点；没有实质变化时不制造空更新。
- **更新范围**：只有项目长期事实发生变化时才改 `PROJECT_CONTEXT.md`；只改当前断点时只更新 `SESSION_STATE.md`。任务较小且没有新的持久事实时，不要求同步改写两者。
- **复用经验**：项目使用 `tasks/lessons.md` 时，仅记录尚未进入规则或项目文档的可复用经验；使用 `tasks/todo.md` 或工具计划记录进行中事项，避免重复维护进度。
- **来源与时效**：把推断标记为推断；易变化的事实记录日期或来源。记忆与当前用户指令、代码、配置或可复现证据冲突时，以当前指令和证据为准，并在适当时修正记忆。
- **隐私与安全**：不保存凭证、私钥、原始个人数据、完整对话/工具日志或不必要的个人信息；共享仓库不保存用户私人偏好。
- **可选长期记忆**：跨工具记忆仅使用本地 ai-memory 方案；默认不部署、不启动，也不要求 API Key。需要自动采集时，先按《多工具部署配置指南》显式安装原生 hooks/MCP，并创建本机忽略的 `.ai-memory.toml`；未启用或服务不可用时继续依靠本仓库 Markdown，不得阻塞任务。记忆只辅助导航，必须用当前代码、规范和证据复核。
- **共享记忆技能**：涉及跨会话延续、长期项目决策、研究或文档/设计方案时，按需使用 `.agents/skills/cross-tool-memory/SKILL.md`；不保存完整对话、凭证或未经核实的结论。
- **活体文档与代码追溯**：项目长期技术文档统一维护于 `docs/` 下（需求 `docs/specs/`、架构 `docs/architecture/`、接口与配置参考 `docs/reference/`、用户操作指南 `docs/guides/`）。各文档头部 Frontmatter 声明 `modules`（关联代码路径）与 `depends_on`。在开发或使用 `/comet` 流程时，按启发式阈值（新增模块、改动 2+ 接口或关键配置）同步更新对应文档，保证代码与文档双向追溯；详见 `.agents/skills/living-documentation/SKILL.md`。
## 功能完成检查清单（Definition of Done）

完成功能开发或需求实现后，必须按顺序执行以下步骤，缺一不可：

1. [ ] **测试验证**：运行相关测试（单元/集成），确认全部通过，提供真实运行证据
2. [ ] **更新 SESSION_STATE.md**：记录已完成事项、实际验证证据、未完成步骤和仍有效的风险
3. [ ] **更新 PROJECT_CONTEXT.md**：如有架构变更、技术决策或长期约束变化，同步更新；仅断点变化时跳过
4. [ ] **执行代码审查**：你必须自己调用 `open-code-review` 技能（或 `ocr` CLI）执行审查，行号锚定、全量覆盖。严禁询问用户是否要审查，直接执行
5. [ ] **清零缺陷**：根据审查意见修复，Critical / High 缺陷清零后方可合并

> 严禁跳过第 4 步直接合并。未出示审查证据前，不得声称任务完成。

## 目录级规则索引

当项目为 Monorepo 或存在高隔离独立子模块时，仅在必要子目录下按需创建 `AGENTS.md`：
- 在确有独立边界的子模块中新增其 `AGENTS.md`，定义专属 In/Out Scope 与快速验证命令；普通目录直接继承本文件，避免重复根规则。

## 本项目专有红线（上游同步）

- 跟随上游 `origin/main`，**用 merge 同步，禁止 rebase**，禁止推送到上游；同步步骤见 `PROJECT_CONTEXT.md` 第六节。
- 新增 Tauri 命令必须同步：`src-tauri/build.rs` 命令清单、`src-tauri/capabilities/manager.json`、`src-tauri/permissions/autogenerated/<cmd>.toml`。
- `permissions/autogenerated/*.toml` 仅换行符变化时不要提交。
- 本地特色功能尽量集中在独立函数/文件（如 `src/cue-cloud-viewer.ts`）或带注释的区块，减少与上游的冲突面。
