//! 命令行入口：`run`（独立本地多角色协作）与 `agent`（契约驱动的分布式执行节点）。

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, Subcommand};
use yezelhlev::ordo::orgy::v1::{CodeTaskSpec, RoleAssignment, RunnerProfile};

use orgy::collab::{SandboxRoleRunner, execute_code_task_collab};
use orgy::control::{AgentConfig, run_agent_blocking};
use orgy::error::Result;
use orgy::harness::HarnessRegistry;
use orgy::sandbox::{DockerSandboxConfig, DockerSandboxDriver, WorktreeSandboxDriver};

#[derive(Parser, Debug)]
#[command(
    name = "orgy",
    version,
    about = "沙箱化多智能体代码协作与执行引擎（支持独立本地运行或对接 yezelhlev 契约控制面）"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// 在本地独立执行一次多角色代码协作任务（Coder → Verify → Reviewer），产出纯文件树 Patch 与评审报告
    Run {
        /// 目标 Git 仓库 URL 或本地路径
        #[arg(long, default_value = ".")]
        repo: String,
        /// 基线分支或提交引用
        #[arg(long, default_value = "HEAD")]
        base_ref: String,
        /// 任务目标描述
        #[arg(long)]
        goal: String,
        /// Coder 角色 Agent 配置（如 agy:helium、dsh:default）
        #[arg(long, default_value = "agy:helium")]
        coder: String,
        /// Reviewer 角色 Agent 配置（如 agy:neon、dsh:default）
        #[arg(long, default_value = "agy:neon")]
        reviewer: String,
        /// 最大协作轮次
        #[arg(long, default_value_t = 3)]
        max_rounds: u32,
        /// 每轮编码后执行的验证命令（可重复指定）
        #[arg(long = "verify")]
        verify_commands: Vec<String>,
        /// 单轮超时秒数
        #[arg(long, default_value_t = 300)]
        turn_timeout_secs: u64,
        /// 沙箱驱动模式：worktree（本机隔离）或 docker（容器隔离）
        #[arg(long, env = "ORGY_SANDBOX_MODE", default_value = "worktree")]
        sandbox_mode: String,
        /// Docker 沙箱镜像（仅 sandbox_mode=docker 时生效）
        #[arg(
            long,
            env = "ORGY_DOCKER_IMAGE",
            default_value = "orgy-sandbox:latest"
        )]
        docker_image: String,
        /// 沙箱临时工作目录根路径
        #[arg(long, env = "ORGY_WORK_ROOT", default_value = ".orgy-work")]
        work_root: PathBuf,
        /// 产物输出目录（写出 changes.patch 与 review-report.md；默认仅打印摘要）
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// 作为无入站执行节点主动出站对接遵循 yezelhlev.ordo.orgy.v1 契约的控制面
    Agent {
        /// 控制面 ConnectRPC 地址
        #[arg(long, env = "ORGY_ORDO_URL", default_value = "http://127.0.0.1:8080")]
        ordo_url: String,
        /// 拥有 runner:register / runner:lease 权限的 Bearer Token
        #[arg(long, env = "ORGY_RUNNER_TOKEN", default_value = "dev-runner-token")]
        token: String,
        /// 稳定节点标识（例如 local-win-01、oracle-exec-01）
        #[arg(long, env = "ORGY_NODE_ID", default_value = "local-win-01")]
        node_id: String,
        /// 逗号分隔的能力标签（例如 sandbox.worktree,harness.dsh,harness.agy；
        /// 如本节点持有 Git 写凭据并承担审批后分支推送，请显式追加 git.publish）
        #[arg(
            long,
            env = "ORGY_CAPABILITIES",
            default_value = "sandbox.worktree,harness.dsh"
        )]
        capabilities: String,
        /// 最大并发槽位
        #[arg(long, default_value_t = 2)]
        max_concurrency: u32,
        /// 沙箱驱动模式：worktree（本机隔离）或 docker（容器隔离）
        #[arg(long, env = "ORGY_SANDBOX_MODE", default_value = "worktree")]
        sandbox_mode: String,
        /// Docker 沙箱镜像（仅 sandbox_mode=docker 时生效）
        #[arg(
            long,
            env = "ORGY_DOCKER_IMAGE",
            default_value = "orgy-sandbox:latest"
        )]
        docker_image: String,
        /// 沙箱与发布临时目录根路径
        #[arg(long, env = "ORGY_WORK_ROOT", default_value = ".orgy-agent-work")]
        work_root: PathBuf,
        /// 仅执行控制面干跑（不启动真实 Harness，用于快速验证链路）
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// 仅执行一轮拉单后退出（用于联调测试）
        #[arg(long, default_value_t = false)]
        once: bool,
    },
}

/// 命令分发。返回值即进程退出码：0 成功，1 需人工接管或未通过。
pub fn dispatch(cwd: &Path, cli: Cli) -> Result<u8> {
    match cli.command {
        Command::Run {
            repo,
            base_ref,
            goal,
            coder,
            reviewer,
            max_rounds,
            verify_commands,
            turn_timeout_secs,
            sandbox_mode,
            docker_image,
            work_root,
            out_dir,
        } => {
            let resolved_work_root = if work_root.is_absolute() {
                work_root
            } else {
                cwd.join(work_root)
            };
            let resolved_repo = if Path::new(&repo).exists() {
                fs::canonicalize(&repo)
                    .unwrap_or_else(|_| cwd.join(&repo))
                    .to_string_lossy()
                    .into_owned()
            } else {
                repo
            };

            let spec = CodeTaskSpec {
                repo_url: resolved_repo,
                base_ref,
                goal_summary: goal,
                role_assignments: vec![
                    RoleAssignment {
                        role: "coder".into(),
                        agent_profile: coder,
                        ..Default::default()
                    },
                    RoleAssignment {
                        role: "reviewer".into(),
                        agent_profile: reviewer,
                        ..Default::default()
                    },
                ],
                max_rounds: Some(max_rounds),
                verification_commands: verify_commands,
                ..Default::default()
            };

            let run_id = format!("local-{}", uuid::Uuid::new_v4());
            let harnesses = HarnessRegistry::from_env();
            let sandbox_root = resolved_work_root.join("sandboxes");
            let log_root = resolved_work_root.join("logs");
            let turn_timeout = Duration::from_secs(turn_timeout_secs.max(30));

            let outcome = if sandbox_mode.eq_ignore_ascii_case("docker") {
                let driver = DockerSandboxDriver::new(DockerSandboxConfig {
                    image: docker_image,
                    log_root,
                    ..Default::default()
                });
                let runner = SandboxRoleRunner {
                    driver: &driver,
                    harnesses: &harnesses,
                    inside_container: true,
                };
                execute_code_task_collab(
                    &run_id,
                    &spec,
                    &sandbox_root,
                    turn_timeout,
                    &runner,
                    None,
                    |msg| println!("[orgy] {msg}"),
                )?
            } else {
                let driver = WorktreeSandboxDriver::new(log_root);
                let runner = SandboxRoleRunner {
                    driver: &driver,
                    harnesses: &harnesses,
                    inside_container: false,
                };
                execute_code_task_collab(
                    &run_id,
                    &spec,
                    &sandbox_root,
                    turn_timeout,
                    &runner,
                    None,
                    |msg| println!("[orgy] {msg}"),
                )?
            };

            let verdict_label = if outcome.approved_by_reviewer {
                "APPROVE"
            } else if outcome.escalated_to_human {
                "ESCALATE_HUMAN"
            } else {
                "REQUEST_CHANGES"
            };
            println!("最终结论   : {verdict_label}");
            println!("完成轮次   : {}", outcome.rounds_completed);
            println!("耗时       : {} ms", outcome.total_wall_ms);
            println!("变更文件数 : {}", outcome.extracted_patch.changed_files.len());
            println!("Patch 大小 : {} bytes", outcome.extracted_patch.bytes_len);
            println!("SHA-256    : {}", outcome.extracted_patch.sha256_hex);

            if let Some(dir) = out_dir {
                let target = if dir.is_absolute() { dir } else { cwd.join(dir) };
                fs::create_dir_all(&target)?;
                let patch_path = target.join("changes.patch");
                let report_path = target.join("review-report.md");
                fs::write(&patch_path, &outcome.extracted_patch.unified_diff)?;
                fs::write(&report_path, &outcome.review_report_markdown)?;
                println!("已写出 Patch : {}", patch_path.display());
                println!("已写出报告   : {}", report_path.display());
            }

            Ok(u8::from(!outcome.approved_by_reviewer))
        }
        Command::Agent {
            ordo_url,
            token,
            node_id,
            capabilities,
            max_concurrency,
            sandbox_mode,
            docker_image,
            work_root,
            dry_run,
            once,
        } => {
            let caps: Vec<String> = capabilities
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            run_agent_blocking(AgentConfig {
                ordo_url,
                token,
                node_id,
                profile: RunnerProfile::Full,
                capabilities: caps,
                max_concurrency,
                lease_ttl_seconds: 60,
                sandbox_mode,
                docker_image,
                work_root: if work_root.is_absolute() {
                    work_root
                } else {
                    cwd.join(work_root)
                },
                dry_run,
                once,
            })?;
            Ok(0)
        }
    }
}
