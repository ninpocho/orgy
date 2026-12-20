//! 命令行入口：`init` / `run` / `status`（M0.md §7.1）。

use std::path::Path;

use clap::{Parser, Subcommand};

use crate::db::Db;
use crate::error::{Error, Result};
use crate::git::Repo;
use crate::supervisor::{db_path, Supervisor, ACCEPTED_REF};

#[derive(Parser, Debug)]
#[command(
    name = "orgy",
    version,
    about = "ORGY：单机多智能体研发流水线（M0 极简原型）"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// 在仓库中创建 .orgy/ 目录、状态库与初始 accepted ref
    Init,
    /// 执行一个任务（M0 仅完成 FRESH 判定，其余步骤待实现）
    Run {
        /// 任务 ID，例如 T-1
        task_id: String,
    },
    /// 准备任务工作区并记录启动指纹（M0 调试命令，不启动 CLI）
    Prepare {
        /// 任务 ID，例如 T-1
        task_id: String,
    },
    /// 查看任务状态
    Status,
    /// 作为执行节点主动出站连接 ordo 控制面（Phase 1）
    Agent {
        /// ordo 控制面 ConnectRPC 地址
        #[arg(long, env = "ORGY_ORDO_URL", default_value = "http://127.0.0.1:8080")]
        ordo_url: String,
        /// 拥有 runner:register / runner:lease 的 Bearer Token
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
            default_value = "ninpocho/orgy-sandbox:latest"
        )]
        docker_image: String,
        /// 沙箱与发布临时目录根路径
        #[arg(long, env = "ORGY_WORK_ROOT", default_value = ".orgy-agent-work")]
        work_root: std::path::PathBuf,
        /// 仅执行控制面干跑（不启动真实 Harness，用于快速验证链路）
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// 仅执行一轮拉单后退出（用于联调测试）
        #[arg(long, default_value_t = false)]
        once: bool,
    },
}

/// 命令分发。返回值即进程退出码：0 成功，1 任务未通过。
pub fn dispatch(cwd: &Path, cli: Cli) -> Result<u8> {
    match cli.command {
        Command::Init => {
            init(cwd)?;
            Ok(0)
        }
        Command::Run { task_id } => run(cwd, &task_id),
        Command::Status => {
            status(cwd)?;
            Ok(0)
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
            crate::control::run_agent_blocking(crate::control::AgentConfig {
                ordo_url,
                token,
                node_id,
                profile: yezelhlev::ordo::orgy::v1::RunnerProfile::Full,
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
        Command::Prepare { task_id } => {
            let sup = Supervisor::open(cwd)?;
            let ctx = sup.prepare_attempt(&task_id)?;
            println!("任务       : {}", ctx.task_id);
            println!("尝试序号   : {}", ctx.attempt_num);
            println!("基线提交   : {}", ctx.base_commit);
            println!("工作区     : {}", ctx.worktree.display());
            println!("spec_digest: {}", short(&ctx.spec_digest));
            println!("plan_digest: {}", short(&ctx.plan_digest));
            println!("日志路径   : {}", ctx.log_path.display());
            Ok(0)
        }
    }
}

/// `orgy run`：FRESH 判定 → 准备 → 执行一次 Attempt → 输出 verdict。
fn run(cwd: &Path, task_id: &str) -> Result<u8> {
    let sup = Supervisor::open(cwd)?;
    match sup.fresh_check(task_id)? {
        crate::supervisor::Freshness::Fresh => {
            println!("任务 {task_id} 已是 FRESH，无需重跑。");
            return Ok(0);
        }
        crate::supervisor::Freshness::Stale(reason) => {
            println!("任务 {task_id} 需要执行，原因：{reason}");
        }
    }

    let ctx = sup.prepare_attempt(task_id)?;
    println!(
        "开始第 {} 次尝试（基线 {}）…",
        ctx.attempt_num,
        short(&ctx.base_commit)
    );
    let outcome = sup.run_attempt(&ctx)?;

    println!("结论       : {}", outcome.verdict.as_str());
    println!("说明       : {}", outcome.verdict.detail());
    println!("退出码     : {:?}", outcome.exit_code);
    if let Some(snapshot) = &outcome.snapshot_commit {
        println!("快照提交   : {}", short(snapshot));
    }
    println!("日志       : {}", outcome.log_path.display());

    if outcome.verdict == crate::supervisor::Verdict::Passed {
        println!("\n注意：L3（staging 独立验收）与晋升尚未实现，本候选还不能算完成。");
    }
    Ok(u8::from(outcome.verdict != crate::supervisor::Verdict::Passed))
}

/// 初始化：校验主工作区干净 → 建目录 → 建库 → 固定 accepted ref。
///
/// 护栏来自 M0.md §2：初始化时必须确认人类主工作区没有未提交修改
/// （`.orgy/` 自身的变化不算），否则任务工作区会丢失人类的本地改动。
fn init(cwd: &Path) -> Result<()> {
    let repo = Repo::discover(cwd)?;
    let root = repo.root().to_path_buf();

    let dirty: Vec<String> = repo
        .status_porcelain()?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter(|line| !is_orgy_path(line))
        .map(|line| line.to_string())
        .collect();
    if !dirty.is_empty() {
        let preview: Vec<&str> = dirty.iter().take(5).map(|s| s.as_str()).collect();
        return Err(Error::Config(format!(
            "主工作区存在未提交修改，请先提交或暂存（共 {} 项）：\n{}",
            dirty.len(),
            preview.join("\n")
        )));
    }

    std::fs::create_dir_all(root.join(".orgy").join("spec").join("tasks"))?;
    std::fs::create_dir_all(root.join(".orgy").join("runtime"))?;

    let db = Db::open(&db_path(&root))?;
    drop(db);

    if repo.has_head()? {
        match repo.read_ref(ACCEPTED_REF)? {
            Some(sha) => println!("refs/orgy/accepted 已存在：{sha}"),
            None => {
                let head = repo.head()?;
                repo.update_ref(ACCEPTED_REF, &head)?;
                println!("已创建 refs/orgy/accepted = {head}");
            }
        }
    } else {
        println!("仓库尚无任何提交；accepted ref 需在首次提交后再创建。");
    }

    println!("初始化完成：.orgy/spec/tasks 与 .orgy/runtime 已就绪。");
    Ok(())
}

fn status(cwd: &Path) -> Result<()> {
    let repo = Repo::discover(cwd)?;
    let path = db_path(repo.root());
    if !path.is_file() {
        return Err(Error::Config(
            "未找到 .orgy/runtime/state.db，请先运行 `orgy init`".into(),
        ));
    }
    let db = Db::open(&path)?;
    let rows = db.list_tasks()?;
    if rows.is_empty() {
        println!("尚无任务记录。");
        return Ok(());
    }
    println!(
        "{:<8} {:<16} {:<10} {:<10} accepted",
        "task", "status", "spec", "plan"
    );
    for row in rows {
        println!(
            "{:<8} {:<16} {:<10} {:<10} {}",
            row.task_id,
            row.status,
            short(&row.spec_digest),
            short(&row.plan_digest),
            row.accepted_commit.as_deref().map(short).unwrap_or("-")
        );
    }
    Ok(())
}

fn short(s: &str) -> &str {
    s.get(..8).unwrap_or(s)
}

/// `git status --porcelain` 的一行是否只涉及 `.orgy/`。
fn is_orgy_path(line: &str) -> bool {
    // 格式形如 " M .orgy/spec/x.yaml" 或 "?? .orgy/runtime/"
    let path = line.get(3..).unwrap_or("").trim();
    path.starts_with(".orgy/") || path == ".orgy"
}
