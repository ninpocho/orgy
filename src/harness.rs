//! M1.2 外部 Harness CLI 适配器集合：
//! - `DshAdapter`：DeepSeek Harness（API Key 注入、`dsh --profile headless --json`）
//! - `AgyAdapter`：Antigravity CLI（OAuth 登录态、`-p`、`--model`、`--effort`、
//!   `--output-format stream-json`、`--json-schema`、`agy usage --json` 订阅额度解析）
//! - `HarnessInvocation`：将抽象 `agent_profile`（如 `agy:helium`、`agy:neon:high`、`dsh:default`）
//!   翻译为可投递给 `SandboxDriver` 的 `SandboxExecRequest`，不泄漏 CLI 细节到 `yezelhlev`。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::Value;
use yezelhlev::common::v1::QuotaUsage;

use crate::error::{Error, Result};
use crate::runtime::{HarnessAdapter, SandboxExecRequest};

/// 解析 DeepSeek Harness (`dsh`) 的 JS 入口文件（供宿主机直接通过 `node <bin.js>` 启动，避开 Windows `.cmd`/`.ps1` shim）。
pub fn resolve_dsh_bin() -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("ORGY_DSH_BIN") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Ok(path);
        }
        return Err(Error::Config(format!(
            "ORGY_DSH_BIN 指向的文件不存在：{}",
            path.display()
        )));
    }

    let candidates = [
        std::env::var_os("APPDATA").map(|appdata| {
            PathBuf::from(appdata)
                .join("npm")
                .join("node_modules")
                .join("@deepseek-ai")
                .join("dsh")
                .join("lib")
                .join("bin.js")
        }),
        std::env::var_os("USERPROFILE").map(|home| {
            PathBuf::from(home)
                .join("AppData")
                .join("Roaming")
                .join("npm")
                .join("node_modules")
                .join("@deepseek-ai")
                .join("dsh")
                .join("lib")
                .join("bin.js")
        }),
        Some(PathBuf::from("/usr/local/lib/node_modules/@deepseek-ai/dsh/lib/bin.js")),
        Some(PathBuf::from("/usr/lib/node_modules/@deepseek-ai/dsh/lib/bin.js")),
    ];
    for candidate in candidates.into_iter().flatten() {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    Err(Error::Config(
        "找不到 DSH 的 JS 入口（@deepseek-ai/dsh/lib/bin.js）。\
         请用 ORGY_DSH_BIN 指定绝对路径，或先 `npm i -g @deepseek-ai/dsh`。"
            .into(),
    ))
}

/// 解析后的抽象 Agent Profile（例如 `agy:helium`、`agy:neon:high`、`dsh:default`）。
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
            return Err(Error::Config("agent_profile 不能为空".into()));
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
}

/// 单轮角色调用上下文（传给具体 HarnessAdapter 构造沙箱命令）。
#[derive(Debug, Clone)]
pub struct RoleInvocationSpec {
    pub role: String,
    pub profile: ParsedAgentProfile,
    pub prompt: String,
    /// 可选 JSON Schema 路径（供 Reviewer 强制结构化输出，如 `agy --json-schema`）。
    pub json_schema_path: Option<String>,
    pub timeout: Duration,
    /// 是否运行在 Linux Docker 容器内（影响可执行文件路径选择）。
    pub inside_container: bool,
}

/// 日志脱敏：确保 API Key 等短期注入凭据绝不会泄漏进 `EmitMandateEvent` 或落盘日志。
pub fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if secret.len() >= 6 {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

/// DeepSeek Harness (`dsh`) 适配器 — API Key 凭据路径。
#[derive(Debug, Clone, Default)]
pub struct DshAdapter {
    /// 注入到沙箱进程的 API Key 环境变量（例如 `DEEPSEEK_API_KEY`）。
    pub api_key_env: HashMap<String, String>,
}

impl DshAdapter {
    pub fn from_env() -> Self {
        let mut api_key_env = HashMap::new();
        for key in ["DEEPSEEK_API_KEY", "OPENAI_API_KEY", "DSH_API_KEY"] {
            if let Ok(val) = std::env::var(key)
                && !val.trim().is_empty()
            {
                api_key_env.insert(key.to_string(), val);
            }
        }
        Self { api_key_env }
    }

    pub fn build_exec_request(&self, spec: &RoleInvocationSpec) -> Result<SandboxExecRequest> {
        let (program, mut args) = if spec.inside_container {
            ("dsh".to_string(), Vec::new())
        } else {
            // Windows 宿主机直接跑 `node <bin.js>` 避开 .ps1/.cmd shim 参数边界问题
            let bin = resolve_dsh_bin()?;
            let node = std::env::var("ORGY_NODE").unwrap_or_else(|_| "node".to_string());
            (node, vec![bin.to_string_lossy().into_owned()])
        };

        args.extend([
            "--profile".into(),
            "headless".into(),
            "--json".into(),
            "--permission-mode".into(),
            "workspace-write".into(),
            "--approval-policy".into(),
            "never".into(),
            "-".into(),
        ]);

        Ok(SandboxExecRequest {
            program,
            args,
            env: self.api_key_env.clone(),
            stdin: Some(spec.prompt.clone()),
            timeout: spec.timeout,
            allow_public_network: true,
            cancel: None,
        })
    }
}

impl HarnessAdapter for DshAdapter {
    fn harness_name(&self) -> &'static str {
        "dsh"
    }

    fn capability_tag(&self) -> &'static str {
        "harness.dsh"
    }

    fn check_available(&self) -> bool {
        resolve_dsh_bin().is_ok()
            || Command::new("dsh")
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
    }
}

/// Antigravity CLI (`agy`) 适配器 — OAuth 登录态 + 同 Harness 多模型分角色（如 `neon` / `helium`）。
#[derive(Debug, Clone)]
pub struct AgyAdapter {
    pub binary: String,
    /// 可选：容器/沙箱内的自定义 `HOME` 或配置路径。
    pub extra_env: HashMap<String, String>,
}

impl Default for AgyAdapter {
    fn default() -> Self {
        Self {
            binary: std::env::var("ORGY_AGY_BIN").unwrap_or_else(|_| "agy".to_string()),
            extra_env: HashMap::new(),
        }
    }
}

impl AgyAdapter {
    pub fn build_exec_request(&self, spec: &RoleInvocationSpec) -> Result<SandboxExecRequest> {
        let program = if spec.inside_container {
            "agy".to_string()
        } else {
            self.binary.clone()
        };

        let mut args = vec![
            "-p".into(),
            spec.prompt.clone(),
            "--output-format".into(),
            "stream-json".into(),
            "--print-timeout".into(),
            format!("{}s", spec.timeout.as_secs().max(10)),
            // 仅在隔离沙箱内使用（零宿主机 .git、零 GitHub 写凭据、封禁私网）
            "--dangerously-skip-permissions".into(),
        ];

        if let Some(model) = &spec.profile.model {
            args.push("--model".into());
            args.push(model.clone());
        }
        if let Some(effort) = &spec.profile.effort {
            args.push("--effort".into());
            args.push(effort.clone());
        }
        if let Some(schema_path) = &spec.json_schema_path {
            args.push("--json-schema".into());
            args.push(schema_path.clone());
        }

        Ok(SandboxExecRequest {
            program,
            args,
            env: self.extra_env.clone(),
            stdin: None,
            timeout: spec.timeout,
            allow_public_network: true,
            cancel: None,
        })
    }

    /// 检查 OAuth 登录态（`agy login --status` 退出码 0 表示已登录）。
    pub fn check_logged_in(&self) -> bool {
        Command::new(&self.binary)
            .args(["login", "--status"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    /// 采集当前订阅套餐额度（`agy usage --json`），供上报 `BudgetUsage.quota_usages`。
    pub fn query_subscription_quota(&self) -> Vec<QuotaUsage> {
        let Ok(out) = Command::new(&self.binary)
            .args(["usage", "--json"])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&out.stdout);
        parse_agy_usage_json(&text)
    }
}

impl HarnessAdapter for AgyAdapter {
    fn harness_name(&self) -> &'static str {
        "agy"
    }

    fn capability_tag(&self) -> &'static str {
        "harness.agy"
    }

    fn check_available(&self) -> bool {
        Command::new(&self.binary)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
}

/// 解析 `agy usage --json` 输出为标准 `yezelhlev.common.v1.QuotaUsage` 列表（宽松兼容多种字段名）。
pub fn parse_agy_usage_json(raw: &str) -> Vec<QuotaUsage> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let mut results = Vec::new();

    let items = if let Some(arr) = val.as_array() {
        arr.clone()
    } else if let Some(arr) = val.get("quotas").and_then(Value::as_array) {
        arr.clone()
    } else if let Some(arr) = val.get("models").and_then(Value::as_array) {
        arr.clone()
    } else {
        vec![val]
    };

    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let label = obj
            .get("model")
            .or_else(|| obj.get("name"))
            .or_else(|| obj.get("bucket"))
            .and_then(Value::as_str)
            .unwrap_or("agy-subscription");
        let remaining_pct = obj
            .get("remainingPercent")
            .or_else(|| obj.get("remaining_percent"))
            .or_else(|| obj.get("remaining_pct"))
            .and_then(Value::as_f64)
            .map(|v| v.clamp(0.0, 100.0));
        let consumed = obj
            .get("used")
            .or_else(|| obj.get("consumed"))
            .and_then(Value::as_f64)
            .or_else(|| remaining_pct.map(|rem| (100.0 - rem).max(0.0)))
            .unwrap_or(0.0);
        let window_label = obj
            .get("window")
            .or_else(|| obj.get("resetWindow"))
            .and_then(Value::as_str)
            .map(str::to_string);

        if remaining_pct.is_some() || obj.contains_key("used") || obj.contains_key("consumed") {
            results.push(QuotaUsage {
                provider: format!("agy:{label}"),
                unit: if remaining_pct.is_some() {
                    "percent".into()
                } else {
                    "units".into()
                },
                consumed,
                remaining_percent: remaining_pct,
                window_label,
                ..Default::default()
            });
        }
    }

    results
}

/// 统一 Harness 路由注册表：根据 `agent_profile` 选择对应适配器构建执行请求。
pub struct HarnessRegistry {
    pub dsh: DshAdapter,
    pub agy: AgyAdapter,
}

impl HarnessRegistry {
    pub fn from_env() -> Self {
        Self {
            dsh: DshAdapter::from_env(),
            agy: AgyAdapter::default(),
        }
    }

    pub fn build_exec_request(&self, spec: &RoleInvocationSpec) -> Result<SandboxExecRequest> {
        match spec.profile.harness.as_str() {
            "dsh" => self.dsh.build_exec_request(spec),
            "agy" => self.agy.build_exec_request(spec),
            other => Err(Error::Config(format!(
                "暂不支持的 Harness '{}'（Phase 1 首发支持 dsh / agy）",
                other
            ))),
        }
    }

    pub fn all_secrets(&self) -> Vec<&str> {
        self.dsh.api_key_env.values().map(String::as_str).collect()
    }
}

/// 在沙箱中自动探测并列出可用 Harness 能力标签。
pub fn detect_available_harness_capabilities(registry: &HarnessRegistry, _cwd: &Path) -> Vec<String> {
    let mut caps = Vec::new();
    if registry.dsh.check_available() {
        caps.push(registry.dsh.capability_tag().to_string());
    }
    if registry.agy.check_available() {
        caps.push(registry.agy.capability_tag().to_string());
    }
    caps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 解析同harness多模型与effort配置() {
        let p1 = ParsedAgentProfile::parse("agy:helium").unwrap();
        assert_eq!(p1.harness, "agy");
        assert_eq!(p1.model.as_deref(), Some("helium"));
        assert_eq!(p1.effort, None);

        let p2 = ParsedAgentProfile::parse("agy:neon:high").unwrap();
        assert_eq!(p2.harness, "agy");
        assert_eq!(p2.model.as_deref(), Some("neon"));
        assert_eq!(p2.effort.as_deref(), Some("high"));

        let p3 = ParsedAgentProfile::parse("dsh:default").unwrap();
        assert_eq!(p3.harness, "dsh");
        assert_eq!(p3.model, None);
    }

    #[test]
    fn agy命令组装支持模型切换与json_schema强约束() {
        let agy = AgyAdapter::default();
        let spec = RoleInvocationSpec {
            role: "reviewer".into(),
            profile: ParsedAgentProfile::parse("agy:neon:high").unwrap(),
            prompt: "Review the diff".into(),
            json_schema_path: Some("/workspace/handoff/review.schema.json".into()),
            timeout: Duration::from_secs(120),
            inside_container: true,
        };
        let req = agy.build_exec_request(&spec).unwrap();
        assert_eq!(req.program, "agy");
        assert!(req.args.windows(2).any(|w| w == ["--model", "neon"]));
        assert!(req.args.windows(2).any(|w| w == ["--effort", "high"]));
        assert!(req.args.windows(2).any(|w| w == ["--output-format", "stream-json"]));
        assert!(
            req.args
                .windows(2)
                .any(|w| w == ["--json-schema", "/workspace/handoff/review.schema.json"])
        );
    }

    #[test]
    fn 解析agy订阅额度json并脱敏密钥() {
        let raw = r#"{"quotas":[{"model":"neon","remainingPercent":72.5,"window":"5h"},{"model":"helium","remainingPercent":95.0,"window":"5h"}]}"#;
        let parsed = parse_agy_usage_json(raw);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].provider, "agy:neon");
        assert_eq!(parsed[0].remaining_percent, Some(72.5));
        assert_eq!(parsed[0].consumed, 27.5);
        assert_eq!(parsed[0].window_label.as_deref(), Some("5h"));

        let cleaned = redact_secrets("failed auth with key sk-secret-123456!", &["sk-secret-123456"]);
        assert_eq!(cleaned, "failed auth with key [REDACTED]!");
    }
}
