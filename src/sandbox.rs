//! 双模式 `SandboxDriver` 实现：
//! - `WorktreeSandboxDriver`：本机受控隔离进程（自动剔除宿主机 Git/云写凭据环境变量、
//!   跨平台进程树收容与独立 stdout/stderr 采集）；
//! - `DockerSandboxDriver`：跨架构（`linux/amd64` / `linux/arm64`）容器隔离驱动，
//!   限制文件系统破坏半径、CPU/内存/PID 限额、支持可选构建缓存挂载、敏感环境变量
//!   经子进程环境而非命令行明文传入，超时或取消立即 `docker rm -f`。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use crate::error::{Error, Result};
use crate::process::{CaptureOptions, Job, run_captured_with_options};
use crate::runtime::{SandboxDriver, SandboxExecOutput, SandboxExecRequest, SandboxHandle};

/// 绝不允许从宿主机泄漏进 Agent 执行环境的敏感环境变量。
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

/// 为沙箱创建受管双目录句柄（`workspace` + `handoff`）。
pub fn allocate_sandbox_handle(
    sandbox_root: &Path,
    sandbox_id: &str,
    base_sha: String,
) -> Result<SandboxHandle> {
    let base = sandbox_root.join(sandbox_id);
    let workspace_dir = base.join("workspace");
    let handoff_dir = base.join("handoff");

    for dir in [&workspace_dir, &handoff_dir] {
        fs::create_dir_all(dir)?;
    }

    Ok(SandboxHandle {
        sandbox_id: sandbox_id.to_string(),
        base_sha,
        workspace_dir,
        handoff_dir,
    })
}

/// 本机进程沙箱驱动（零 Docker 依赖，适合本地快速开发和宿主机工具链环境）。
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

        // 剥离宿主机高危写凭据环境变量
        for key in BLOCKED_HOST_ENV_KEYS {
            cmd.env_remove(key);
        }
        cmd.env("ORGY_HANDOFF_DIR", &handle.handoff_dir);
        cmd.env("ORGY_WORKSPACE_DIR", &handle.workspace_dir);
        for (k, v) in &req.env {
            if BLOCKED_HOST_ENV_KEYS.contains(&k.as_str()) {
                continue;
            }
            cmd.env(k, v);
        }

        let log_prefix = self
            .log_root
            .join(format!("{}-{}", handle.sandbox_id, uuid::Uuid::new_v4()));
        let job = Job::new()?;
        let stdin_bytes = req.stdin.as_deref().unwrap_or("").as_bytes();
        let opts = CaptureOptions {
            cancel: req.cancel.clone(),
            on_stdout_line: req.on_stdout_line.clone(),
            on_stderr_line: req.on_stderr_line.clone(),
        };
        let run = run_captured_with_options(cmd, &job, &log_prefix, req.timeout, stdin_bytes, &opts)?;
        let stdout = fs::read_to_string(&run.stdout_path).unwrap_or_default();
        let stderr = fs::read_to_string(&run.stderr_path).unwrap_or_default();
        let _ = fs::remove_file(&run.stdout_path);
        let _ = fs::remove_file(&run.stderr_path);

        Ok(SandboxExecOutput {
            exit_code: run.exit_code,
            stdout,
            stderr,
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
    /// 预装 git 与目标工具链/Harness 的容器镜像（支持 linux/amd64 与 linux/arm64）。
    pub image: String,
    /// 允许联网时使用的 Docker 网络名（默认 `"bridge"` 开箱即用；可按需切换为受限隔离网桥）。
    pub network: String,
    pub memory_limit: String,
    pub cpu_limit: String,
    pub pids_limit: u32,
    /// 可选：受控挂载进容器的 OAuth 凭据目录（如 `agy` 配置副本）。
    pub oauth_mount: Option<(PathBuf, String)>,
    /// 可选：构建依赖缓存挂载列表 `(宿主机路径, 容器内路径)`，如 cargo/npm 缓存避免每次冷编译。
    pub cache_mounts: Vec<(PathBuf, String)>,
    pub log_root: PathBuf,
}

impl Default for DockerSandboxConfig {
    fn default() -> Self {
        Self {
            image: "orgy-sandbox:latest".into(),
            network: "bridge".into(),
            memory_limit: "2g".into(),
            cpu_limit: "2.0".into(),
            pids_limit: 256,
            oauth_mount: None,
            cache_mounts: Vec::new(),
            log_root: PathBuf::from("./.orgy-logs"),
        }
    }
}

/// Docker 容器沙箱驱动（隔离文件破坏半径与工具链环境、限制资源、零明文命令行密钥）。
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

    /// 组装 `docker run` 参数与需经子进程环境传递的变量（敏感值绝不出现在 CLI 参数中）。
    pub fn build_docker_run_spec(
        &self,
        handle: &SandboxHandle,
        container_name: &str,
        req: &SandboxExecRequest,
    ) -> (Vec<String>, Vec<(String, String)>) {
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
                self.config.network.clone()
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

        for (host_dir, container_dir) in &self.config.cache_mounts {
            args.push("-v".into());
            args.push(format!("{}:{}:rw", host_dir.display(), container_dir));
        }

        // 仅传 `-e KEY`（不带 `=VAL`），由 `docker` 子进程的环境变量传入，防止宿主机 `ps` 暴露密钥
        let mut keys: Vec<&String> = req.env.keys().collect();
        keys.sort();
        let mut pass_envs = Vec::new();
        for k in keys {
            if BLOCKED_HOST_ENV_KEYS.contains(&k.as_str()) {
                continue;
            }
            args.push("-e".into());
            args.push(k.clone());
            pass_envs.push((k.clone(), req.env[k].clone()));
        }

        args.push(self.config.image.clone());
        args.push(req.program.clone());
        args.extend(req.args.iter().cloned());
        (args, pass_envs)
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
        let (docker_args, pass_envs) = self.build_docker_run_spec(handle, &container_name, req);

        let mut cmd = Command::new("docker");
        cmd.args(&docker_args);
        for key in BLOCKED_HOST_ENV_KEYS {
            cmd.env_remove(key);
        }
        for (k, v) in &pass_envs {
            cmd.env(k, v);
        }

        let log_prefix = self.config.log_root.join(&container_name);
        let job = Job::new()?;
        let stdin_bytes = req.stdin.as_deref().unwrap_or("").as_bytes();
        let opts = CaptureOptions {
            cancel: req.cancel.clone(),
            on_stdout_line: req.on_stdout_line.clone(),
            on_stderr_line: req.on_stderr_line.clone(),
        };
        let run = run_captured_with_options(cmd, &job, &log_prefix, req.timeout, stdin_bytes, &opts)?;

        if run.timed_out || run.cancelled {
            let _ = Command::new("docker")
                .args(["rm", "-f", &container_name])
                .output();
        }

        let stdout = fs::read_to_string(&run.stdout_path).unwrap_or_default();
        let stderr = fs::read_to_string(&run.stderr_path).unwrap_or_default();
        let _ = fs::remove_file(&run.stdout_path);
        let _ = fs::remove_file(&run.stderr_path);

        Ok(SandboxExecOutput {
            exit_code: run.exit_code,
            stdout,
            stderr,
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
    fn docker参数不暴露明文密钥并支持缓存挂载与网络切换() {
        let driver = DockerSandboxDriver::new(DockerSandboxConfig {
            cache_mounts: vec![(PathBuf::from("/host/cargo-cache"), "/root/.cargo".into())],
            ..Default::default()
        });
        let handle = SandboxHandle {
            sandbox_id: "sb-123456".into(),
            base_sha: "0123456789abcdef".into(),
            workspace_dir: PathBuf::from("/host/workspace"),
            handoff_dir: PathBuf::from("/host/handoff"),
        };

        let mut env = HashMap::new();
        env.insert("DEEPSEEK_API_KEY".into(), "sk-safe-injected".into());
        env.insert("GITHUB_TOKEN".into(), "ghp_MUST_BE_STRIPPED".into());

        // 1. 断网验证阶段 -> --network none
        let req_offline = SandboxExecRequest {
            program: "cargo".into(),
            args: vec!["test".into()],
            env,
            stdin: None,
            timeout: Duration::from_secs(30),
            allow_public_network: false,
            cancel: None,
            on_stdout_line: None,
            on_stderr_line: None,
        };
        let (args, pass_envs) = driver.build_docker_run_spec(&handle, "orgy-test", &req_offline);
        assert!(args.windows(2).any(|w| w == ["--network", "none"]));
        assert!(args.windows(2).any(|w| w == ["--cap-drop", "ALL"]));
        assert!(args.iter().any(|a| a.contains("no-new-privileges:true")));
        assert!(
            args.windows(2).any(|w| w == ["-e", "DEEPSEEK_API_KEY"]),
            "应仅通过 -e KEY 透传变量名"
        );
        assert!(
            !args.iter().any(|a| a.contains("sk-safe-injected")),
            "密钥明文绝不能出现在 docker 命令行参数里"
        );
        assert!(!args.iter().any(|a| a.contains("GITHUB_TOKEN")));
        assert!(
            pass_envs
                .iter()
                .any(|(k, v)| k == "DEEPSEEK_API_KEY" && v == "sk-safe-injected")
        );
        assert!(
            !pass_envs.iter().any(|(k, _)| k == "GITHUB_TOKEN"),
            "高危凭据必须被过滤"
        );
        assert!(
            args.iter()
                .any(|a| a.contains("/host/cargo-cache:/root/.cargo:rw")),
            "应挂载构建缓存目录"
        );

        // 2. 联网调用阶段 -> 配置网络
        let req_online = SandboxExecRequest {
            allow_public_network: true,
            ..req_offline
        };
        let (args_online, _) = driver.build_docker_run_spec(&handle, "orgy-test", &req_online);
        assert!(args_online.windows(2).any(|w| w == ["--network", "bridge"]));
    }
}
