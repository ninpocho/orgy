//! M1.2 双模式 `SandboxDriver` 实现：
//! - `WorktreeSandboxDriver`：本机受控隔离目录 + Windows Job Object / 超时进程树强杀
//!   （自动清除宿主机敏感凭据环境变量，绝不暴露宿主机真实 `.git/`）；
//! - `DockerSandboxDriver`：跨架构（`linux/amd64` / `linux/arm64`）容器隔离驱动，
//!   支持 `--network none` 或独立受限网桥（配合 `DOCKER-USER` 阻断 `100.64.0.0/10`、
//!   RFC1918 私网与 `169.254.0.0/16` 云元数据地址）、CPU/内存/PID 限额与取消即 `docker rm -f`。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use crate::error::{Error, Result};
use crate::process::{Job, run_captured_with_cancel};
use crate::runtime::{SandboxDriver, SandboxExecOutput, SandboxExecRequest, SandboxHandle};

/// 绝不允许从宿主机泄漏进 Agent 执行环境的敏感环境变量前缀/精确名。
const BLOCKED_HOST_ENV_KEYS: &[&str] = &[
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GIT_ASKPASS",
    "SSH_AUTH_SOCK",
    "ORGY_RUNNER_TOKEN",
    "ORDO_TOKENS_JSON",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
];

/// 为沙箱创建一个全新的受管三目录句柄（`clean_baseline` + `workspace` + `handoff`）。
pub fn allocate_sandbox_handle(sandbox_root: &Path, sandbox_id: &str) -> Result<SandboxHandle> {
    let base = sandbox_root.join(sandbox_id);
    let clean_baseline_dir = base.join("clean_baseline");
    let workspace_dir = base.join("workspace");
    let handoff_dir = base.join("handoff");

    for dir in [&clean_baseline_dir, &workspace_dir, &handoff_dir] {
        fs::create_dir_all(dir)?;
    }

    Ok(SandboxHandle {
        sandbox_id: sandbox_id.to_string(),
        clean_baseline_dir,
        workspace_dir,
        handoff_dir,
    })
}

/// 本机进程沙箱驱动（零 Docker 依赖，适合本地快速开发和宿主机专用 Harness）。
#[derive(Debug, Clone, Default)]
pub struct WorktreeSandboxDriver {
    pub log_root: PathBuf,
}

impl WorktreeSandboxDriver {
    pub fn new(log_root: PathBuf) -> Self {
        Self { log_root }
    }
}

impl SandboxDriver for WorktreeSandboxDriver {
    fn driver_name(&self) -> &'static str {
        "worktree-process"
    }

    fn capability_tag(&self) -> &'static str {
        "sandbox.worktree"
    }

    fn exec(&self, handle: &SandboxHandle, req: &SandboxExecRequest) -> Result<SandboxExecOutput> {
        let started = Instant::now();
        let mut cmd = Command::new(&req.program);
        cmd.args(&req.args);
        cmd.current_dir(&handle.workspace_dir);

        // 剥离宿主机高危凭据环境变量
        for key in BLOCKED_HOST_ENV_KEYS {
            cmd.env_remove(key);
        }
        cmd.env("ORGY_HANDOFF_DIR", &handle.handoff_dir);
        cmd.env("ORGY_WORKSPACE_DIR", &handle.workspace_dir);
        for (k, v) in &req.env {
            cmd.env(k, v);
        }

        let log_file = self
            .log_root
            .join(format!("{}-{}.log", handle.sandbox_id, uuid::Uuid::new_v4()));
        let job = Job::new()?;
        let stdin_bytes = req.stdin.as_deref().unwrap_or("").as_bytes();
        let run =
            run_captured_with_cancel(cmd, &job, &log_file, req.timeout, stdin_bytes, req.cancel.as_ref())?;
        let combined = fs::read_to_string(&run.log_path).unwrap_or_default();
        let _ = fs::remove_file(&run.log_path);

        Ok(SandboxExecOutput {
            exit_code: run.exit_code,
            stdout: combined,
            stderr: String::new(),
            wall_ms: started.elapsed().as_millis() as u64,
            timed_out: run.timed_out,
            cancelled: run.cancelled,
        })
    }

    fn destroy(&self, handle: &SandboxHandle) -> Result<()> {
        if let Some(parent) = handle.workspace_dir.parent()
            && parent.exists()
        {
            let _ = fs::remove_dir_all(parent);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct DockerSandboxConfig {
    /// 预装 git 与目标 Harness 的基础镜像（支持 linux/amd64 与 linux/arm64）。
    pub image: String,
    /// 允许访问公网时挂接的受限 Docker 网桥名（配合宿主机 `DOCKER-USER` 规则屏蔽私网）。
    pub isolated_network: String,
    pub memory_limit: String,
    pub cpu_limit: String,
    pub pids_limit: u32,
    /// 可选：受控挂载进容器的 OAuth 凭据目录（例如 `agy` 单次任务副本）。
    pub oauth_mount: Option<(PathBuf, String)>,
    pub log_root: PathBuf,
}

impl Default for DockerSandboxConfig {
    fn default() -> Self {
        Self {
            image: "ninpocho/orgy-sandbox:latest".into(),
            isolated_network: "orgy-isolated-egress".into(),
            memory_limit: "2g".into(),
            cpu_limit: "2.0".into(),
            pids_limit: 256,
            oauth_mount: None,
            log_root: PathBuf::from("./.orgy-logs"),
        }
    }
}

/// 生产级 Docker 容器沙箱驱动（零 `.git` 宿主挂载、零写凭据、防私网横向移动）。
#[derive(Debug, Clone)]
pub struct DockerSandboxDriver {
    pub config: DockerSandboxConfig,
}

impl DockerSandboxDriver {
    pub fn new(config: DockerSandboxConfig) -> Self {
        Self { config }
    }

    /// 检查本机 Docker 守护进程是否可达。
    pub fn check_available() -> bool {
        Command::new("docker")
            .args(["info", "--format", "{{.ServerVersion}}"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    /// 组装加固的 `docker run` 参数（纯函数，方便单元测试审计所有安全标志）。
    pub fn build_docker_run_args(
        &self,
        handle: &SandboxHandle,
        container_name: &str,
        req: &SandboxExecRequest,
    ) -> Vec<String> {
        let mut args = vec![
            "run".into(),
            "--rm".into(),
            "-i".into(),
            "--name".into(),
            container_name.into(),
            "--memory".into(),
            self.config.memory_limit.clone(),
            "--cpus".into(),
            self.config.cpu_limit.clone(),
            "--pids-limit".into(),
            self.config.pids_limit.to_string(),
            "--cap-drop".into(),
            "ALL".into(),
            "--security-opt".into(),
            "no-new-privileges:true".into(),
            "--network".into(),
            if req.allow_public_network {
                self.config.isolated_network.clone()
            } else {
                "none".into()
            },
            "-w".into(),
            "/workspace/repo".into(),
            "-v".into(),
            format!("{}:/workspace/repo:rw", handle.workspace_dir.display()),
            "-v".into(),
            format!("{}:/workspace/handoff:rw", handle.handoff_dir.display()),
            "-e".into(),
            "ORGY_HANDOFF_DIR=/workspace/handoff".into(),
            "-e".into(),
            "ORGY_WORKSPACE_DIR=/workspace/repo".into(),
        ];

        if let Some((host_dir, container_dir)) = &self.config.oauth_mount {
            args.push("-v".into());
            args.push(format!("{}:{}:rw", host_dir.display(), container_dir));
        }

        // 按固定键序注入显式允许的每轮环境变量（绝不透传宿主机全量 env）
        let mut keys: Vec<&String> = req.env.keys().collect();
        keys.sort();
        for k in keys {
            if BLOCKED_HOST_ENV_KEYS.contains(&k.as_str()) {
                continue;
            }
            args.push("-e".into());
            args.push(format!("{k}={}", req.env[k]));
        }

        args.push(self.config.image.clone());
        args.push(req.program.clone());
        args.extend(req.args.iter().cloned());
        args
    }

    /// 输出宿主机 Linux 侧推荐的 `DOCKER-USER` 防火墙规则脚本（封禁 Tailscale、私网与云元数据）。
    pub fn recommended_firewall_rules(bridge_iface: &str) -> String {
        format!(
            "# Drop container egress to Tailscale CGNAT, RFC1918 private LANs, and Cloud Metadata\n\
             iptables -I DOCKER-USER -i {bridge_iface} -d 100.64.0.0/10 -j DROP\n\
             iptables -I DOCKER-USER -i {bridge_iface} -d 10.0.0.0/8 -j DROP\n\
             iptables -I DOCKER-USER -i {bridge_iface} -d 172.16.0.0/12 -j DROP\n\
             iptables -I DOCKER-USER -i {bridge_iface} -d 192.168.0.0/16 -j DROP\n\
             iptables -I DOCKER-USER -i {bridge_iface} -d 169.254.0.0/16 -j DROP\n\
             ip6tables -I DOCKER-USER -i {bridge_iface} -d fd00:ec2::254/128 -j DROP\n"
        )
    }
}

impl SandboxDriver for DockerSandboxDriver {
    fn driver_name(&self) -> &'static str {
        "docker-container"
    }

    fn capability_tag(&self) -> &'static str {
        "sandbox.docker"
    }

    fn exec(&self, handle: &SandboxHandle, req: &SandboxExecRequest) -> Result<SandboxExecOutput> {
        let started = Instant::now();
        let container_name = format!(
            "orgy-{}-{}",
            &handle.sandbox_id[..handle.sandbox_id.len().min(12)],
            &uuid::Uuid::new_v4().to_string()[..8]
        );
        let docker_args = self.build_docker_run_args(handle, &container_name, req);

        let mut cmd = Command::new("docker");
        cmd.args(&docker_args);

        let log_file = self.config.log_root.join(format!("{container_name}.log"));
        let job = Job::new()?;
        let stdin_bytes = req.stdin.as_deref().unwrap_or("").as_bytes();
        let run =
            run_captured_with_cancel(cmd, &job, &log_file, req.timeout, stdin_bytes, req.cancel.as_ref())?;

        if run.timed_out || run.cancelled {
            // 确保宿主机侧立即强制回收超时或被取消的容器
            let _ = Command::new("docker")
                .args(["rm", "-f", &container_name])
                .output();
        }

        let combined = fs::read_to_string(&run.log_path).unwrap_or_default();
        let _ = fs::remove_file(&run.log_path);

        Ok(SandboxExecOutput {
            exit_code: run.exit_code,
            stdout: combined,
            stderr: String::new(),
            wall_ms: started.elapsed().as_millis() as u64,
            timed_out: run.timed_out,
            cancelled: run.cancelled,
        })
    }

    fn destroy(&self, handle: &SandboxHandle) -> Result<()> {
        if let Some(parent) = handle.workspace_dir.parent()
            && parent.exists()
        {
            fs::remove_dir_all(parent).map_err(Error::Io)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::Duration;

    #[test]
    fn docker参数包含完整安全加固并屏蔽高危环境变量() {
        let driver = DockerSandboxDriver::new(DockerSandboxConfig::default());
        let handle = SandboxHandle {
            sandbox_id: "sb-123456".into(),
            clean_baseline_dir: PathBuf::from("/host/clean_baseline"),
            workspace_dir: PathBuf::from("/host/workspace"),
            handoff_dir: PathBuf::from("/host/handoff"),
        };

        let mut env = HashMap::new();
        env.insert("DEEPSEEK_API_KEY".into(), "sk-safe-injected".into());
        env.insert("GITHUB_TOKEN".into(), "ghp_MUST_BE_STRIPPED".into());

        // 1. 断网测试阶段 -> --network none
        let req_offline = SandboxExecRequest {
            program: "cargo".into(),
            args: vec!["test".into()],
            env: env.clone(),
            stdin: None,
            timeout: Duration::from_secs(30),
            allow_public_network: false,
            cancel: None,
        };
        let args = driver.build_docker_run_args(&handle, "orgy-test", &req_offline);
        assert!(args.windows(2).any(|w| w == ["--network", "none"]));
        assert!(args.windows(2).any(|w| w == ["--cap-drop", "ALL"]));
        assert!(args.iter().any(|a| a.contains("no-new-privileges:true")));
        assert!(args.iter().any(|a| a == "DEEPSEEK_API_KEY=sk-safe-injected"));
        assert!(!args.iter().any(|a| a.contains("GITHUB_TOKEN")));
        assert!(
            !args.iter().any(|a| a.contains("clean_baseline")),
            "绝不能把宿主机 clean_baseline 挂进容器"
        );

        // 2. 联网调用外部 Harness 阶段 -> 受限独立网桥
        let req_online = SandboxExecRequest {
            allow_public_network: true,
            ..req_offline
        };
        let args_online = driver.build_docker_run_args(&handle, "orgy-test", &req_online);
        assert!(
            args_online
                .windows(2)
                .any(|w| w == ["--network", "orgy-isolated-egress"])
        );

        let fw = DockerSandboxDriver::recommended_firewall_rules("br-orgy");
        assert!(fw.contains("100.64.0.0/10"));
        assert!(fw.contains("169.254.0.0/16"));
    }
}
