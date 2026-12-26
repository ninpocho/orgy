//! 可插拔外部 Harness CLI 适配器集合与注册表：
//!
//! - `DshAdapter`：DeepSeek Harness（`dsh --profile headless --json`，stdin 传 prompt，
//!   按角色区分 `read-only`/`workspace-write`，校验 `final.reason.kind == "completed"`）；
//! - `AgyAdapter`：Antigravity CLI（`--input-format stream-json --output-format stream-json`
//!   走 stdin 绕开 Windows 32KB 命令行限制，内置短名→真实 slug 映射、`--json-schema`
//!   优先读取 `result.structured_output`、`agy usage --json` 兼容 `groups[].buckets[].remaining_fraction`）；
//! - `HarnessRegistry`：基于 `HashMap<String, Arc<dyn HarnessAdapter>>` 的统一注册表，
//!   便于后续零侵入接入 `claude` / `codex` / `opencode` 等其他 CLI。

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::runtime::{
    HarnessAdapter, ParsedTurnOutput, QuotaReading, RoleInvocationSpec, SandboxExecOutput,
    SandboxExecRequest, TokenUsage,
};

/// 解析 DeepSeek Harness (`dsh`) 的 JS 入口文件（供宿主机直接通过 `node <bin.js>` 启动，
/// 避开 Windows `.cmd`/`.ps1` shim 的参数与退出码边界问题）。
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
        Some(PathBuf::from(
            "/usr/local/lib/node_modules/@deepseek-ai/dsh/lib/bin.js",
        )),
        Some(PathBuf::from(
            "/usr/lib/node_modules/@deepseek-ai/dsh/lib/bin.js",
        )),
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

/// 日志脱敏：确保 API Key 等短期注入凭据绝不会泄漏进事件流或落盘报告。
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

    fn build_exec_request(&self, spec: &RoleInvocationSpec) -> Result<SandboxExecRequest> {
        if spec.profile.model.is_some() || spec.profile.effort.is_some() {
            return Err(Error::Config(format!(
                "dsh headless CLI 不支持通过命令行指定 model/effort（收到 '{}'）；请使用 'dsh' 或 'dsh:default' 并在 dsh profile 配置中切换模型",
                spec.profile.display_label()
            )));
        }

        let (program, mut args) = if spec.inside_container {
            ("dsh".to_string(), Vec::new())
        } else {
            let bin = resolve_dsh_bin()?;
            let node = std::env::var("ORGY_NODE").unwrap_or_else(|_| "node".to_string());
            (node, vec![bin.to_string_lossy().into_owned()])
        };

        let permission_mode = if spec.read_only {
            "read-only"
        } else {
            "workspace-write"
        };

        args.extend([
            "--profile".into(),
            "headless".into(),
            "--json".into(),
            "--permission-mode".into(),
            permission_mode.into(),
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
            on_stdout_line: None,
            on_stderr_line: None,
        })
    }

    fn parse_turn_output(&self, output: &SandboxExecOutput) -> Result<ParsedTurnOutput> {
        parse_dsh_ndjson(&output.stdout, &output.stderr)
    }

    fn secrets(&self) -> Vec<&str> {
        self.api_key_env.values().map(String::as_str).collect()
    }
}

/// 解析 `dsh --profile headless --json` 的 stdout NDJSON 流，严格按其契约校验
/// `final.reason.kind == "completed"` 并累计各 `step_end` 的 Token 消耗。
pub fn parse_dsh_ndjson(stdout: &str, stderr: &str) -> Result<ParsedTurnOutput> {
    let mut session_id: Option<String> = None;
    let mut last_error: Option<String> = None;
    let mut final_event: Option<Value> = None;
    let mut usage = TokenUsage::default();
    let mut has_usage = false;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(kind) = val.get("type").and_then(Value::as_str) else {
            continue;
        };
        match kind {
            "session" => {
                if let Some(sid) = val.get("sessionId").and_then(Value::as_str) {
                    session_id = Some(sid.to_string());
                }
            }
            "status" => {
                if val.get("phase").and_then(Value::as_str) == Some("step_end")
                    && let Some(u) = val.get("usage").and_then(Value::as_object)
                {
                    has_usage = true;
                    usage.input_tokens += u.get("inputTokens").and_then(Value::as_u64).unwrap_or(0);
                    usage.output_tokens +=
                        u.get("outputTokens").and_then(Value::as_u64).unwrap_or(0);
                    usage.thinking_tokens += u
                        .get("reasoningTokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    usage.cache_read_tokens += u
                        .get("cacheReadTokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    usage.total_tokens += u
                        .get("totalTokens")
                        .and_then(Value::as_u64)
                        .unwrap_or_else(|| {
                            u.get("inputTokens").and_then(Value::as_u64).unwrap_or(0)
                                + u.get("outputTokens").and_then(Value::as_u64).unwrap_or(0)
                        });
                }
            }
            "error" => {
                if let Some(msg) = val.get("message").and_then(Value::as_str) {
                    last_error = Some(msg.to_string());
                }
            }
            "final" => {
                if let Some(sid) = val.get("sessionId").and_then(Value::as_str) {
                    session_id = Some(sid.to_string());
                }
                final_event = Some(val);
            }
            _ => {}
        }
    }

    if let Some(final_val) = final_event {
        let reason_kind = final_val
            .get("reason")
            .and_then(|r| r.get("kind"))
            .and_then(Value::as_str);
        if reason_kind != Some("completed") {
            let reason_detail = final_val
                .get("reason")
                .map(|r| r.to_string())
                .unwrap_or_else(|| "null".into());
            return Err(Error::Other(format!(
                "dsh 终态未完成（reason={reason_detail}）{}",
                format_stderr_suffix(stderr)
            )));
        }
        let final_text = final_val
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        return Ok(ParsedTurnOutput {
            final_text,
            structured_json: None,
            token_usage: has_usage.then_some(usage),
            session_id,
        });
    }

    if let Some(err_msg) = last_error {
        return Err(Error::Other(format!(
            "dsh 报告错误：{err_msg}{}",
            format_stderr_suffix(stderr)
        )));
    }

    Err(Error::Other(format!(
        "dsh stdout 中未找到终态 final 事件{}",
        format_stderr_suffix(stderr)
    )))
}

/// 将 `agy` 短名别名映射到官方真实模型 slug（完整 slug 原样透传）。
///
/// 返回 `(resolved_model_slug, effective_effort_flag)`：
/// - `Orchestrator` 不支持独立 `--effort`，自动忽略 effort；
/// - 常见短名（`helium`/`neon`/`carbon`/`hydrogen`）结合 `effort` 合成合法 slug。
pub fn resolve_agy_model(raw: &str, effort: Option<&str>) -> (String, Option<String>) {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let effort_lower = effort.map(|e| e.trim().to_ascii_lowercase());

    match lower.as_str() {
        "helium" => match effort_lower.as_deref() {
            Some("low") => ("gemini-helium-low".into(), None),
            Some("medium") => ("gemini-helium-medium".into(), None),
            Some("high") | None => ("gemini-helium-high".into(), None),
            Some("xhigh") => ("gemini-helium-xhigh".into(), None),
            Some(_) => ("gemini-helium-high".into(), effort.map(str::to_string)),
        },
        "neon" => match effort_lower.as_deref() {
            Some("low") => ("gemini-4-neon-low".into(), None),
            Some("medium") => ("gemini-4-neon-medium".into(), None),
            Some("high") | None => ("gemini-4-neon-high".into(), None),
            Some("xhigh") => ("gemini-4-neon-xhigh".into(), None),
            Some(_) => ("gemini-4-neon-high".into(), effort.map(str::to_string)),
        },
        "carbon" => match effort_lower.as_deref() {
            Some("low") => ("gemini-4-carbon-low".into(), None),
            Some("medium") => ("gemini-4-carbon-medium".into(), None),
            Some("high") | None => ("gemini-4-carbon-high".into(), None),
            Some(_) => ("gemini-4-carbon-high".into(), effort.map(str::to_string)),
        },
        "hydrogen" => match effort_lower.as_deref() {
            Some("low") => ("gemini-4-hydrogen-low".into(), None),
            Some("medium") | None => ("gemini-4-hydrogen-medium".into(), None),
            Some("high") => ("gemini-4-hydrogen-high".into(), None),
            Some("xhigh") => ("gemini-4-hydrogen-xhigh".into(), None),
            Some(_) => (
                "gemini-4-hydrogen-medium".into(),
                effort.map(str::to_string),
            ),
        },
        "orchestrator" | "orchestrator-carbon" => ("gemini-pro-orchestrator".into(), None),
        "orchestrator-neon" => ("gemini-pro-orchestrator-neon".into(), None),
        _ => {
            let eff = if lower.starts_with("gemini-pro-orchestrator") {
                None
            } else {
                effort.map(str::to_string)
            };
            (trimmed.to_string(), eff)
        }
    }
}

/// Antigravity CLI (`agy`) 适配器 — OAuth 登录态 + 同 Harness 多模型分角色 + stdin stream-json。
#[derive(Debug, Clone)]
pub struct AgyAdapter {
    pub binary: String,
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
    /// 检查 OAuth 登录态（`agy login --status` 退出码 0 表示已登录）。
    pub fn check_logged_in(&self) -> bool {
        Command::new(&self.binary)
            .args(["login", "--status"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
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

    fn build_exec_request(&self, spec: &RoleInvocationSpec) -> Result<SandboxExecRequest> {
        let program = if spec.inside_container {
            "agy".to_string()
        } else {
            self.binary.clone()
        };

        // 使用 `--input-format stream-json --output-format stream-json` 从 stdin 喂入 prompt，
        // 彻底绕开 Windows 32KB 命令行长度限制与引号转义问题（官方文档明确要求不与 `-p` 同用）。
        let mut args = vec![
            "--input-format".into(),
            "stream-json".into(),
            "--output-format".into(),
            "stream-json".into(),
            "--disable-slash-commands".into(),
            "--print-timeout".into(),
            format!("{}s", spec.timeout.as_secs().max(10)),
            "--dangerously-skip-permissions".into(),
        ];

        let effective_effort = if let Some(model) = &spec.profile.model {
            let (resolved_slug, eff) = resolve_agy_model(model, spec.profile.effort.as_deref());
            args.push("--model".into());
            args.push(resolved_slug);
            eff
        } else {
            spec.profile.effort.clone()
        };

        if let Some(effort) = effective_effort {
            args.push("--effort".into());
            args.push(effort);
        }
        if let Some(schema_path) = &spec.json_schema_path {
            args.push("--json-schema".into());
            args.push(schema_path.clone());
        }

        let stdin_payload = format!(
            "{}\n",
            json!({
                "event": "user",
                "message": {
                    "content": spec.prompt
                }
            })
        );

        Ok(SandboxExecRequest {
            program,
            args,
            env: self.extra_env.clone(),
            stdin: Some(stdin_payload),
            timeout: spec.timeout,
            allow_public_network: true,
            cancel: None,
            on_stdout_line: None,
            on_stderr_line: None,
        })
    }

    fn parse_turn_output(&self, output: &SandboxExecOutput) -> Result<ParsedTurnOutput> {
        parse_agy_stream_json(&output.stdout, &output.stderr)
    }

    fn query_quota(&self) -> Vec<QuotaReading> {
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

/// 解析 `agy --output-format stream-json`（或 `--output-format json`）输出，
/// 校验 `result.status == "SUCCESS"`，提取 `response`、`structured_output` 与 `usage`。
pub fn parse_agy_stream_json(stdout: &str, stderr: &str) -> Result<ParsedTurnOutput> {
    let mut result_envelope: Option<Value> = None;

    for line in stdout.lines().rev() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val.get("event").and_then(Value::as_str) == Some("result")
            && let Some(inner) = val.get("result")
        {
            result_envelope = Some(inner.clone());
            break;
        }
        if val.get("status").and_then(Value::as_str).is_some()
            && (val.get("response").is_some()
                || val.get("structured_output").is_some()
                || val.get("error").is_some())
        {
            result_envelope = Some(val);
            break;
        }
    }

    let Some(res) = result_envelope else {
        return Err(Error::Other(format!(
            "agy stdout 中未找到终态 result 事件{}",
            format_stderr_suffix(stderr)
        )));
    };

    let status = res.get("status").and_then(Value::as_str).unwrap_or("UNKNOWN");
    if status != "SUCCESS" {
        let err_detail = res
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown agy error");
        return Err(Error::Other(format!(
            "agy 终态非 SUCCESS（status={status}, error={err_detail}）{}",
            format_stderr_suffix(stderr)
        )));
    }

    let final_text = res
        .get("response")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let structured_json = res.get("structured_output").cloned();
    let session_id = res
        .get("conversation_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let token_usage = res
        .get("usage")
        .and_then(Value::as_object)
        .map(|u| TokenUsage {
            input_tokens: u.get("input_tokens").and_then(Value::as_u64).unwrap_or(0),
            output_tokens: u.get("output_tokens").and_then(Value::as_u64).unwrap_or(0),
            thinking_tokens: u
                .get("thinking_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cache_read_tokens: u
                .get("cache_read_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            total_tokens: u.get("total_tokens").and_then(Value::as_u64).unwrap_or(0),
        });

    Ok(ParsedTurnOutput {
        final_text,
        structured_json,
        token_usage,
        session_id,
    })
}

/// 解析 `agy usage --json` 输出为原生 `QuotaReading` 列表。
///
/// 同时兼容：
/// 1. 官方 `command.data.groups[].buckets[]`（或 `groups[].buckets[]`）中的 `remaining_fraction`（`0.0..=1.0`）；
/// 2. 扁平数组格式（`quotas` / `models` 中的 `remainingPercent` / `remaining_percent`）。
pub fn parse_agy_usage_json(raw: &str) -> Vec<QuotaReading> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let mut results = Vec::new();

    // 1. 优先解析官方 groups -> buckets 层级
    let groups = val
        .pointer("/command/data/groups")
        .or_else(|| val.pointer("/data/groups"))
        .or_else(|| val.get("groups"))
        .and_then(Value::as_array);
    if let Some(groups) = groups {
        for group in groups {
            let group_label = group
                .get("label")
                .or_else(|| group.get("name"))
                .or_else(|| group.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("default");
            let Some(buckets) = group.get("buckets").and_then(Value::as_array) else {
                continue;
            };
            for bucket in buckets {
                let Some(obj) = bucket.as_object() else {
                    continue;
                };
                let bucket_id = obj
                    .get("id")
                    .or_else(|| obj.get("window"))
                    .or_else(|| obj.get("name"))
                    .and_then(Value::as_str);
                let remaining_pct = obj
                    .get("remaining_fraction")
                    .or_else(|| obj.get("remainingFraction"))
                    .and_then(Value::as_f64)
                    .map(|f| (f * 100.0).clamp(0.0, 100.0))
                    .or_else(|| {
                        obj.get("remainingPercent")
                            .or_else(|| obj.get("remaining_percent"))
                            .and_then(Value::as_f64)
                            .map(|v| v.clamp(0.0, 100.0))
                    });
                if let Some(rem) = remaining_pct {
                    let window_label = bucket_id
                        .map(str::to_string)
                        .or_else(|| {
                            obj.get("reset_time")
                                .or_else(|| obj.get("resetTime"))
                                .and_then(Value::as_str)
                                .map(str::to_string)
                        });
                    results.push(QuotaReading {
                        provider: format!("agy:{group_label}"),
                        unit: "percent".into(),
                        consumed: (100.0 - rem).clamp(0.0, 100.0),
                        remaining_percent: Some(rem),
                        window_label,
                    });
                }
            }
        }
        if !results.is_empty() {
            return results;
        }
    }

    // 2. 兼容扁平 quotas / models 数组格式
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
            .get("remaining_fraction")
            .or_else(|| obj.get("remainingFraction"))
            .and_then(Value::as_f64)
            .map(|f| (f * 100.0).clamp(0.0, 100.0))
            .or_else(|| {
                obj.get("remainingPercent")
                    .or_else(|| obj.get("remaining_percent"))
                    .or_else(|| obj.get("remaining_pct"))
                    .and_then(Value::as_f64)
                    .map(|v| v.clamp(0.0, 100.0))
            });
        let consumed = obj
            .get("used")
            .or_else(|| obj.get("consumed"))
            .and_then(Value::as_f64)
            .or_else(|| remaining_pct.map(|rem| (100.0 - rem).max(0.0)))
            .unwrap_or(0.0);
        let window_label = obj
            .get("window")
            .or_else(|| obj.get("resetWindow"))
            .or_else(|| obj.get("reset_time"))
            .and_then(Value::as_str)
            .map(str::to_string);

        if remaining_pct.is_some() || obj.contains_key("used") || obj.contains_key("consumed") {
            results.push(QuotaReading {
                provider: format!("agy:{label}"),
                unit: if remaining_pct.is_some() {
                    "percent".into()
                } else {
                    "units".into()
                },
                consumed,
                remaining_percent: remaining_pct,
                window_label,
            });
        }
    }

    results
}

fn format_stderr_suffix(stderr: &str) -> String {
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        String::new()
    } else {
        let snippet: String = trimmed.chars().take(400).collect();
        format!("; stderr: {snippet}")
    }
}

/// 统一可插拔 Harness 注册表：通过 `HashMap<String, Arc<dyn HarnessAdapter>>` 路由执行与解析。
#[derive(Default)]
pub struct HarnessRegistry {
    adapters: HashMap<String, Arc<dyn HarnessAdapter>>,
}

impl HarnessRegistry {
    pub fn from_env() -> Self {
        let mut reg = Self::default();
        reg.register(Arc::new(DshAdapter::from_env()));
        reg.register(Arc::new(AgyAdapter::default()));
        reg
    }

    pub fn register(&mut self, adapter: Arc<dyn HarnessAdapter>) {
        self.adapters
            .insert(adapter.harness_name().to_ascii_lowercase(), adapter);
    }

    pub fn get(&self, name: &str) -> Result<&Arc<dyn HarnessAdapter>> {
        let key = name.to_ascii_lowercase();
        self.adapters.get(&key).ok_or_else(|| {
            let mut supported: Vec<&str> = self.adapters.keys().map(String::as_str).collect();
            supported.sort();
            Error::Config(format!(
                "暂不支持的 Harness '{name}'（当前已注册：{}）",
                supported.join(", ")
            ))
        })
    }

    pub fn build_exec_request(&self, spec: &RoleInvocationSpec) -> Result<SandboxExecRequest> {
        self.get(&spec.profile.harness)?.build_exec_request(spec)
    }

    pub fn parse_turn_output(
        &self,
        harness_name: &str,
        output: &SandboxExecOutput,
    ) -> Result<ParsedTurnOutput> {
        self.get(harness_name)?.parse_turn_output(output)
    }

    pub fn query_quota(&self, harness_name: &str) -> Vec<QuotaReading> {
        self.adapters
            .get(&harness_name.to_ascii_lowercase())
            .map(|a| a.query_quota())
            .unwrap_or_default()
    }

    pub fn all_secrets(&self) -> Vec<&str> {
        self.adapters
            .values()
            .flat_map(|a| a.secrets().into_iter())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::ParsedAgentProfile;
    use std::time::Duration;

    #[test]
    fn 解析同harness多模型与agy别名映射() {
        let p1 = ParsedAgentProfile::parse("agy:helium").unwrap();
        assert_eq!(p1.harness, "agy");
        assert_eq!(
            resolve_agy_model(p1.model.as_deref().unwrap(), p1.effort.as_deref()),
            ("gemini-helium-high".into(), None)
        );

        let p2 = ParsedAgentProfile::parse("agy:neon:xhigh").unwrap();
        assert_eq!(
            resolve_agy_model(p2.model.as_deref().unwrap(), p2.effort.as_deref()),
            ("gemini-4-neon-xhigh".into(), None)
        );

        // 原生完整 slug 原样透传
        assert_eq!(
            resolve_agy_model("gemini-4-carbon-medium", Some("high")),
            ("gemini-4-carbon-medium".into(), Some("high".into()))
        );

        // Orchestrator 自动忽略 --effort
        assert_eq!(
            resolve_agy_model("orchestrator-neon", Some("high")),
            ("gemini-pro-orchestrator-neon".into(), None)
        );
    }

    #[test]
    fn agy命令走stdin_stream_json并正确解析structured_output与usage() {
        let agy = AgyAdapter::default();
        let spec = RoleInvocationSpec {
            role: "reviewer".into(),
            profile: ParsedAgentProfile::parse("agy:neon:high").unwrap(),
            prompt: "Review the diff".into(),
            read_only: true,
            json_schema_path: Some("/workspace/handoff/review.schema.json".into()),
            timeout: Duration::from_secs(120),
            inside_container: true,
        };
        let req = agy.build_exec_request(&spec).unwrap();
        assert_eq!(req.program, "agy");
        assert!(!req.args.iter().any(|a| a == "-p"), "不得与 --input-format stream-json 混用 -p");
        assert!(req.args.windows(2).any(|w| w == ["--input-format", "stream-json"]));
        assert!(req.args.windows(2).any(|w| w == ["--output-format", "stream-json"]));
        assert!(req.args.iter().any(|a| a == "--disable-slash-commands"));
        assert!(req.args.windows(2).any(|w| w == ["--model", "gemini-4-neon-high"]));
        assert!(
            req.args
                .windows(2)
                .any(|w| w == ["--json-schema", "/workspace/handoff/review.schema.json"])
        );
        let stdin_val: Value = serde_json::from_str(req.stdin.as_deref().unwrap().trim()).unwrap();
        assert_eq!(stdin_val["event"], "user");
        assert_eq!(stdin_val["message"]["content"], "Review the diff");

        // 解析真实 stream-json 终态事件（含 structured_output 与 usage）
        let stream = concat!(
            "{\"event\":\"init\",\"conversation_id\":\"cid-1\"}\n",
            "{\"event\":\"result\",\"result\":{\"conversation_id\":\"cid-1\",\"status\":\"SUCCESS\",\"response\":\"{\\\"verdict\\\":\\\"APPROVE\\\"}\",\"structured_output\":{\"verdict\":\"APPROVE\",\"summary\":\"LGTM\",\"blocking_issues\":[]},\"usage\":{\"input_tokens\":100,\"output_tokens\":20,\"thinking_tokens\":10,\"cache_read_tokens\":50,\"total_tokens\":120}}}\n"
        );
        let parsed = parse_agy_stream_json(stream, "").unwrap();
        assert_eq!(parsed.session_id.as_deref(), Some("cid-1"));
        assert_eq!(
            parsed.structured_json.as_ref().unwrap()["verdict"],
            "APPROVE"
        );
        assert_eq!(parsed.token_usage.unwrap().total_tokens, 120);

        // 非 SUCCESS 必须报错
        let err_stream = "{\"event\":\"result\",\"result\":{\"status\":\"ERROR\",\"error\":\"invalid model\"}}\n";
        assert!(parse_agy_stream_json(err_stream, "").is_err());
    }

    #[test]
    fn dsh按角色区分权限并校验终态reason与usage() {
        let dsh = DshAdapter::default();
        let review_spec = RoleInvocationSpec {
            role: "reviewer".into(),
            profile: ParsedAgentProfile::parse("dsh:default").unwrap(),
            prompt: "Review".into(),
            read_only: true,
            json_schema_path: None,
            timeout: Duration::from_secs(60),
            inside_container: true,
        };
        let req = dsh.build_exec_request(&review_spec).unwrap();
        assert!(req.args.windows(2).any(|w| w == ["--permission-mode", "read-only"]));
        assert_eq!(req.stdin.as_deref(), Some("Review"));

        // 显式指定不支持的 model 时应报错而非静默忽略
        let bad_spec = RoleInvocationSpec {
            profile: ParsedAgentProfile::parse("dsh:custom-model").unwrap(),
            ..review_spec
        };
        assert!(dsh.build_exec_request(&bad_spec).is_err());

        // 解析 dsh --json 终态事件与 usage
        let ok_ndjson = concat!(
            "{\"type\":\"session\",\"sessionId\":\"session-123\"}\n",
            "{\"type\":\"status\",\"phase\":\"step_end\",\"usage\":{\"inputTokens\":80,\"outputTokens\":15,\"reasoningTokens\":5,\"totalTokens\":95}}\n",
            "{\"type\":\"final\",\"sessionId\":\"session-123\",\"reason\":{\"kind\":\"completed\"},\"text\":\"{\\\"verdict\\\":\\\"APPROVE\\\"}\"}\n"
        );
        let parsed = parse_dsh_ndjson(ok_ndjson, "").unwrap();
        assert_eq!(parsed.session_id.as_deref(), Some("session-123"));
        assert!(parsed.final_text.contains("APPROVE"));
        assert_eq!(parsed.token_usage.unwrap().total_tokens, 95);

        // reason.kind != completed 必须判失败
        let aborted_ndjson = "{\"type\":\"final\",\"sessionId\":\"s1\",\"reason\":{\"kind\":\"aborted\"},\"text\":\"\"}\n";
        assert!(parse_dsh_ndjson(aborted_ndjson, "").is_err());
    }

    #[test]
    fn 解析agy官方groups_buckets额度与扁平格式并脱敏密钥() {
        let official_raw = r#"{
            "command": {
                "data": {
                    "groups": [
                        {
                            "label": "Gemini",
                            "buckets": [
                                {"id": "5h", "remaining_fraction": 0.725, "reset_time": "2026-12-27T05:00:00Z"},
                                {"id": "7d", "remaining_fraction": 0.90}
                            ]
                        }
                    ]
                }
            }
        }"#;
        let parsed = parse_agy_usage_json(official_raw);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].provider, "agy:Gemini");
        assert!((parsed[0].remaining_percent.unwrap() - 72.5).abs() < 1e-6);
        assert!((parsed[0].consumed - 27.5).abs() < 1e-6);
        assert_eq!(parsed[0].window_label.as_deref(), Some("5h"));

        // 向后兼容旧扁平格式
        let flat_raw = r#"{"quotas":[{"model":"neon","remainingPercent":80.0,"window":"5h"}]}"#;
        let flat = parse_agy_usage_json(flat_raw);
        assert_eq!(flat.len(), 1);
        assert_eq!(flat[0].provider, "agy:neon");
        assert_eq!(flat[0].remaining_percent, Some(80.0));

        let cleaned = redact_secrets("failed auth with key sk-secret-123456!", &["sk-secret-123456"]);
        assert_eq!(cleaned, "failed auth with key [REDACTED]!");
    }
}
