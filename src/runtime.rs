//! 执行层核心抽象：`SandboxDriver`、`HarnessAdapter` 与执行期通用类型。
//!
//! 保持跨平台抽象（支持 Windows 与 Linux amd64/arm64），完全独立于外部控制面
//! 协议类型（`yezelhlev` 仅在 `control` 适配层出现）。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::error::Result;

/// 隔离工作区句柄（本地隔离克隆或 Docker 容器挂载目录）。
#[derive(Debug, Clone)]
pub struct SandboxHandle {
    pub sandbox_id: String,
    /// 工作区基线提交 SHA（原生 Git Diff 参照点）。
    pub base_sha: String,
    /// 挂载进沙箱的工作目录（原生 Git 仓库副本）。
    pub workspace_dir: PathBuf,
    /// 角色交接目录（Docker 内映射为 `/workspace/handoff`）。
    pub handoff_dir: PathBuf,
}

/// 沙箱命令的实时流式输出回调（按行触发，可用于 CLI 实时回显或 SSE 日志）。
pub type OutputLineCallback = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone)]
pub struct SandboxExecRequest {
    pub program: String,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub stdin: Option<String>,
    pub timeout: Duration,
    pub allow_public_network: bool,
    pub cancel: Option<Arc<AtomicBool>>,
    pub on_stdout_line: Option<OutputLineCallback>,
    pub on_stderr_line: Option<OutputLineCallback>,
}

impl std::fmt::Debug for SandboxExecRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxExecRequest")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("env_keys", &self.env.keys().collect::<Vec<_>>())
            .field("has_stdin", &self.stdin.is_some())
            .field("timeout", &self.timeout)
            .field("allow_public_network", &self.allow_public_network)
            .field("has_cancel", &self.cancel.is_some())
            .finish()
    }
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

/// 沙箱驱动抽象（Docker 容器 / 本地隔离进程）。
pub trait SandboxDriver: Send + Sync {
    fn driver_name(&self) -> &'static str;
    fn capability_tag(&self) -> &'static str;
    fn exec(&self, handle: &SandboxHandle, req: &SandboxExecRequest) -> Result<SandboxExecOutput>;
    fn destroy(&self, handle: &SandboxHandle) -> Result<()>;
}

/// 单轮 Agent 调用的 Token 统计（脱离外部控制面类型）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub thinking_tokens: u64,
    pub cache_read_tokens: u64,
    pub total_tokens: u64,
}

/// 订阅额度遥测读数（脱离外部控制面类型，在 `control.rs` 映射为 `QuotaUsage`）。
#[derive(Debug, Clone, PartialEq)]
pub struct QuotaReading {
    pub provider: String,
    pub unit: String,
    pub consumed: f64,
    pub remaining_percent: Option<f64>,
    pub window_label: Option<String>,
}

/// 解析后的抽象 Agent Profile（如 `agy:helium`、`agy:gemini-4-neon-high`、`dsh:default`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAgentProfile {
    pub harness: String,
    pub model: Option<String>,
    pub effort: Option<String>,
}

impl ParsedAgentProfile {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(crate::error::Error::Config("agent_profile 不能为空".into()));
        }
        let mut parts = trimmed.split(':');
        let harness = parts.next().unwrap().to_ascii_lowercase();
        let model = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "default")
            .map(str::to_string);
        let effort = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Ok(Self {
            harness,
            model,
            effort,
        })
    }

    pub fn display_label(&self) -> String {
        match (&self.model, &self.effort) {
            (Some(m), Some(e)) => format!("{}:{m}:{e}", self.harness),
            (Some(m), None) => format!("{}:{m}", self.harness),
            _ => self.harness.clone(),
        }
    }
}

/// 单轮角色调用上下文（传给具体 `HarnessAdapter` 构造沙箱执行请求）。
#[derive(Debug, Clone)]
pub struct RoleInvocationSpec {
    pub role: String,
    pub profile: ParsedAgentProfile,
    pub prompt: String,
    /// 是否以只读权限运行（如 Reviewer 角色，支持只读预设的 Harness 将自动收紧权限）。
    pub read_only: bool,
    /// 可选 JSON Schema 文件路径（供支持 `--json-schema` 的 Harness 强约束结构化输出）。
    pub json_schema_path: Option<String>,
    pub timeout: Duration,
    /// 是否运行在 Linux Docker 容器内（影响可执行文件路径与路径格式）。
    pub inside_container: bool,
}

/// Harness 单轮输出的统一解析结果。
#[derive(Debug, Clone, Default)]
pub struct ParsedTurnOutput {
    /// 最终文本回答（去除事件流包装）。
    pub final_text: String,
    /// 若 Harness 返回了原生结构化 JSON 对象（如 `agy` 的 `result.structured_output`）。
    pub structured_json: Option<serde_json::Value>,
    /// 本轮消耗的 Token 统计（若事件流提供）。
    pub token_usage: Option<TokenUsage>,
    /// 会话 ID（若事件流提供，可用于诊断或未来续接）。
    pub session_id: Option<String>,
}

/// 外部 Harness CLI 可插拔适配器抽象（`dsh`、`agy`，未来 `claude`/`codex`/`opencode`）。
pub trait HarnessAdapter: Send + Sync {
    fn harness_name(&self) -> &'static str;
    fn capability_tag(&self) -> &'static str;
    fn check_available(&self) -> bool;

    /// 将角色调用请求翻译为可投递给 `SandboxDriver` 的执行请求。
    fn build_exec_request(&self, spec: &RoleInvocationSpec) -> Result<SandboxExecRequest>;

    /// 解析本 Harness 的原始 `stdout`/`stderr` 输出，校验终态是否真正成功并提取最终文本与结构化载荷。
    fn parse_turn_output(&self, output: &SandboxExecOutput) -> Result<ParsedTurnOutput>;

    /// 返回需要在日志与诊断输出中脱敏的密钥值列表。
    fn secrets(&self) -> Vec<&str> {
        Vec::new()
    }

    /// 可选：采集当前 Harness 的订阅套餐额度（默认不支持返回空）。
    fn query_quota(&self) -> Vec<QuotaReading> {
        Vec::new()
    }
}
