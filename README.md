# orgy

**沙箱化多智能体代码协作与执行引擎（Rust）**

`orgy` 负责把已有的终端 AI 编程工具（如 `dsh`、`agy` 等 CLI Harness）组织成隔离、可验证、用完即焚的多角色协作流程：在不封装大模型 API、不向沙箱注入 Git 写凭据的前提下，完成代码修改、验证命令执行、结构化代码评审、原生 Git Diff 提取与变更风险汇总，以及审批后的干净分支推送。

它既可以作为**独立本地 CLI 工具**直接对任意 Git 仓库运行代码协作任务，也可以作为**无入站端口的分布式执行节点**，对接任何实现 [`yezelhlev.ordo.orgy.v1`](https://github.com/ninpocho/yezelhlev) ConnectRPC 契约的调度服务端（复杂任务编排交由上层 `ordo` 负责）。

---

## 核心能力

- **多角色协作闭环（`RoleCollabEngine`）**：按轮次串行执行 `Coder → Verification Commands → Reviewer`，支持跨 Harness 协作（如 `dsh` + `agy`）与同 Harness 多模型分工（如 `agy:helium` 写代码、`agy:neon` 审代码）。支持单轮超时与整单总预算控制；Reviewer 输出结构化判定（`APPROVE` / `REQUEST_CHANGES` / `ESCALATE_HUMAN`），超轮次自动熔断并产出高信息密度评审报告（含变更统计表、删除文件高亮、`evidence_anchors` 与验证失败尾部日志）。工作区无论成败一律用完即焚。
- **双沙箱驱动与跨平台进程树收容**：
  - `worktree` 模式：本机隔离副本 + 剥离宿主机 Git/云写凭据环境变量；
  - `docker` 模式：容器隔离文件破坏半径、`--cap-drop ALL`、`no-new-privileges:true`、CPU/内存/PID 限额、可选构建缓存挂载（`--cache-mount`）、环境变量经子进程而非命令行明文传递，超时或取消立即 `docker rm -f`；
  - 进程收容：Windows 使用 Job Object（kill-on-close），Unix/Linux 使用独立进程组（`process_group(0)` + `killpg(SIGKILL)`），`stdout`/`stderr` 独立采集并支持实时行级回调。
- **加固原生 Git 工作区与 Patch 守卫（`patch_guard`）**：
  - 本地仓库优先 `git clone --local`（秒级硬链接且 `.git` 位于工作区内部，规避 Windows `dsh --add-dir` ACL 限制），检出基线后移除 `origin` 写远端；
  - 基于加固参数（禁用 hooks/fsmonitor/ext）的原生 `git diff` 提取补丁，天然遵守 `.gitignore`、支持按需显式允许合法二进制文件改动（`--allow-binary`），并拦截 `.git/`、路径穿越与符号链接（`mode 120000`）。
- **无状态指纹校验发布（`CodePublishExecutor`）**：发布阶段拉取 Patch 并强制校验 SHA-256 与分支名合法性，在全新干净克隆目录中应用补丁并推送目标分支（默认 Push-only，仅在节点显式声明 `git.publish` 能力时承接）。
- **可插拔外部 Harness 注册表**：`HarnessRegistry` 基于统一 `HarnessAdapter` trait 注册：
  - `dsh`（API Key，Coder 用 `workspace-write`、Reviewer 自动收紧为 `read-only`，严格校验 `final.reason.kind == "completed"`）；
  - `agy`（OAuth，通过 `--input-format stream-json --output-format stream-json` 经 stdin 传入 prompt 绕开 Windows 命令行长度上限，内置模型短名→完整 slug 映射、`--json-schema` 优先解析 `result.structured_output`，兼容 `agy usage --json` 额度遥测）。

---

## 目录结构

```text
src/
├── lib.rs          # 库模块导出
├── main.rs         # CLI 入口
├── cli.rs          # `run`（本地独立执行）与 `agent`（契约执行节点）命令定义
├── runtime.rs      # SandboxDriver / HarnessAdapter 抽象与内部领域类型
├── process.rs      # Windows Job Object / Unix 进程组收容、独立 stdout/stderr 与流回调
├── sandbox.rs      # WorktreeSandboxDriver 与 DockerSandboxDriver
├── harness.rs      # 可插拔 HarnessRegistry、dsh/agy 适配器、额度解析与密钥脱敏
├── patch_guard.rs  # 加固原生 Git 隔离工作区、Diff 提取、变更统计与安全护栏
├── collab.rs       # Coder → Verify → Reviewer 多轮协作编排器与增强评审报告
├── publish.rs      # SHA-256 校验、干净克隆应用 Patch 与分支推送执行器
├── control.rs      # yezelhlev.ordo.orgy.v1 边界适配层：出站拉单、并发执行、续租与事件流
└── error.rs        # 统一错误类型
```

---

## 快速开始

### 前置依赖

- Rust toolchain（Edition 2024）与 `git`
- 本地开发时需先在同级目录 `../yezelhlev` 生成 Rust 契约代码（`pnpm run check`），或在发布后切换为 Git Tag 依赖
- 按需安装目标 CLI Harness：`@deepseek-ai/dsh`（配 `DEEPSEEK_API_KEY`）或 `agy`（先完成 `agy login`）

### 编译与测试

```powershell
cargo test
cargo clippy --all-targets
cargo build
```

### 模式一：本地独立运行（无需调度服务端）

对任意本地或远程 Git 仓库执行多角色代码协作，并将验证后的 `changes.patch` 与 `review-report.md` 写出到指定目录：

```powershell
cargo run -- run `
  --repo . `
  --base-ref master `
  --goal "为 parser 模块补充边界单测并修复空输入 panic" `
  --coder agy:helium `
  --reviewer agy:neon `
  --verify "cargo test" `
  --out-dir ./out
```

常用可选参数：
- `--sandbox-mode docker --docker-image <image>`：切换容器隔离执行；
- `--cache-mount C:\Users\you\.cargo:/root/.cargo`：为 Docker 挂载构建缓存（可重复指定）；
- `--verify-network`：允许验证命令阶段访问公网（Docker 默认断网）；
- `--allow-binary`：允许合法的二进制文件改动（默认拦截）；
- `--turn-timeout-secs 300 --total-timeout-secs 900`：分别控制单轮与整单总超时。

### 模式二：作为分布式执行节点运行（对接契约控制面）

以**纯出站**方式（零入站监听端口）连接实现 `yezelhlev.ordo.orgy.v1` 契约的调度服务端：

```powershell
cargo run -- agent `
  --ordo-url http://127.0.0.1:8080 `
  --node-id local-win-01 `
  --token dev-runner-token `
  --capabilities sandbox.worktree,harness.dsh,harness.agy `
  --max-concurrency 2
```

- 仅当本节点持有目标仓库的 Git 写凭据并需要承担分支推送任务时，在 `--capabilities` 中显式追加 `git.publish`。
- 联调链路时可附加 `--dry-run --once` 跳过真实 Harness 调用并完成单轮拉单与结算。

---

## 常用环境变量

| 变量 | 说明 |
| :--- | :--- |
| `ORGY_ORDO_URL` | 契约控制面 ConnectRPC 地址（`agent` 模式） |
| `ORGY_RUNNER_TOKEN` | 具备 `runner:register` / `runner:lease` 权限的 Bearer Token |
| `ORGY_NODE_ID` | 稳定节点标识（若服务端开启 `bound_node_id` 绑定则须一致） |
| `ORGY_CAPABILITIES` | 逗号分隔的能力标签，默认 `sandbox.worktree,harness.dsh` |
| `ORGY_SANDBOX_MODE` | 沙箱模式：`worktree`（默认）或 `docker` |
| `ORGY_DOCKER_IMAGE` | Docker 模式使用的沙箱镜像 |
| `ORGY_WORK_ROOT` | 沙箱与发布临时目录根路径 |
| `DEEPSEEK_API_KEY` | `dsh` Harness 所需的 API Key |
| `ORGY_DSH_BIN` | 显式指定 `@deepseek-ai/dsh/lib/bin.js` 路径（未设时自动探测） |
| `ORGY_AGY_BIN` | 显式指定 `agy` 可执行文件路径（默认 `agy`） |

## License

MIT
