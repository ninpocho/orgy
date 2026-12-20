//! 执行层核心抽象：`SandboxDriver` 与 `HarnessAdapter`。
//!
//! 保持跨平台抽象（支持 Windows 与 Linux amd64/arm64），且不将具体 CLI 参数
//! 或容器镜像耦合进外部协议契约。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::error::Result;

/// 隔离工作区句柄（容器或无 `.git` 污染的本地隔离目录）。
#[derive(Debug, Clone)]
pub struct SandboxHandle {
    pub sandbox_id: String,
    /// 宿主机侧干净基线快照路径（只读对照，用于零 `.git` 解析纯目录 Diff）。
    pub clean_baseline_dir: PathBuf,
    /// 挂载进沙箱的工作目录（一律视为 Tainted 污点区）。
    pub workspace_dir: PathBuf,
    /// 角色交接目录 `/workspace/handoff`。
    pub handoff_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct SandboxExecRequest {
    pub program: String,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub stdin: Option<String>,
    pub timeout: Duration,
    pub allow_public_network: bool,
    pub cancel: Option<Arc<AtomicBool>>,
}

#[derive(Debug, Clone)]
pub struct SandboxExecOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub wall_ms: u64,
    pub timed_out: bool,
    pub cancelled: bool,
}

/// 沙箱驱动抽象（Docker 容器 / 本地 Worktree 隔离）。
pub trait SandboxDriver: Send + Sync {
    fn driver_name(&self) -> &'static str;
    fn capability_tag(&self) -> &'static str;
    fn exec(&self, handle: &SandboxHandle, req: &SandboxExecRequest) -> Result<SandboxExecOutput>;
    fn destroy(&self, handle: &SandboxHandle) -> Result<()>;
}

/// 外部 Harness CLI 适配器抽象（`dsh` API Key、`agy` OAuth、未来 `codex`/`opencode`）。
pub trait HarnessAdapter: Send + Sync {
    fn harness_name(&self) -> &'static str;
    fn capability_tag(&self) -> &'static str;
    fn check_available(&self) -> bool;
}
