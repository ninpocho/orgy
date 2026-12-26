//! 沙箱内多角色协作编排器（`RoleCollabEngine`）：
//!
//! - 串行轮次接力（Round 1..=max_rounds）：`coder` → 可选验证命令 → `reviewer`；
//! - 完全脱离外部控制面 Protobuf 类型，通过原生 `CollabSpec` 驱动；
//! - 工作区采用加固原生 Git 副本，每轮结束自动落盘轻量检查点 commit，任务结束一律用完即焚
//!   （RAII 守卫确保失败/超时/取消均零残留）；
//! - 达最大轮次未 `APPROVE` 时仍销毁工作区，但打包最终 Patch 与高信息密度 `review-report.md`
//!   供人工审阅决策（`ESCALATE_HUMAN`）。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, Result};
use crate::harness::{HarnessRegistry, redact_secrets};
use crate::patch_guard::{
    DiffOptions, ExtractedPatch, FileChangeKind, commit_round_checkpoint, extract_git_diff,
    prepare_isolated_repo,
};
use crate::runtime::{
    OutputLineCallback, ParsedAgentProfile, ParsedTurnOutput, RoleInvocationSpec, SandboxDriver,
    SandboxExecOutput, SandboxExecRequest, SandboxHandle, TokenUsage,
};
use crate::sandbox::allocate_sandbox_handle;

pub const REVIEW_JSON_SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["verdict", "summary", "blocking_issues"],
  "additionalProperties": false,
  "properties": {
    "verdict": {
      "type": "string",
      "enum": ["APPROVE", "REQUEST_CHANGES", "ESCALATE_HUMAN"]
    },
    "summary": { "type": "string", "minLength": 1, "maxLength": 4000 },
    "blocking_issues": {
      "type": "array",
      "items": { "type": "string", "maxLength": 1024 }
    },
    "evidence_anchors": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["path", "excerpt"],
        "properties": {
          "path": { "type": "string" },
          "line_start": { "type": "integer", "minimum": 1 },
          "line_end": { "type": "integer", "minimum": 1 },
          "excerpt": { "type": "string", "maxLength": 2000 }
        }
      }
    }
  }
}"#;

/// 原生角色分配规格（与 `yezelhlev` 解耦）。
#[derive(Debug, Clone)]
pub struct RoleAssignmentSpec {
    pub role: String,
    pub agent_profile: String,
}

/// 原生多角色协作任务规格（与 `yezelhlev` 解耦）。
#[derive(Debug, Clone)]
pub struct CollabSpec {
    pub repo_url: String,
    pub base_ref: String,
    pub goal_summary: String,
    pub role_assignments: Vec<RoleAssignmentSpec>,
    pub max_rounds: u32,
    pub verification_commands: Vec<String>,
    /// 是否允许合法的二进制文件改动。
    pub allow_binary_patch: bool,
    /// 验证命令阶段是否允许访问公网（默认 `false`；依赖在线拉取时可显式开启）。
    pub verify_allow_network: bool,
}

impl Default for CollabSpec {
    fn default() -> Self {
        Self {
            repo_url: ".".into(),
            base_ref: "HEAD".into(),
            goal_summary: String::new(),
            role_assignments: Vec::new(),
            max_rounds: 3,
            verification_commands: Vec::new(),
            allow_binary_patch: false,
            verify_allow_network: false,
        }
    }
}

/// 超时配置：区分单轮上限与整单总预算，防止多轮膨胀突破总 deadline。
#[derive(Debug, Clone, Copy)]
pub struct CollabTimeouts {
    pub per_turn: Duration,
    pub total: Duration,
}

impl CollabTimeouts {
    pub fn new(per_turn: Duration, total: Duration) -> Self {
        let per_turn = per_turn.max(Duration::from_secs(10));
        let total = total.max(per_turn);
        Self { per_turn, total }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReviewVerdict {
    Approve,
    RequestChanges,
    EscalateHuman,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewEvidence {
    pub path: String,
    #[serde(default)]
    pub line_start: Option<u32>,
    #[serde(default)]
    pub line_end: Option<u32>,
    pub excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewDecision {
    pub verdict: ReviewVerdict,
    pub summary: String,
    #[serde(default)]
    pub blocking_issues: Vec<String>,
    #[serde(default)]
    pub evidence_anchors: Vec<ReviewEvidence>,
}

#[derive(Debug, Clone)]
pub struct VerificationRecord {
    pub command: String,
    pub passed: bool,
    pub output_tail: String,
}

#[derive(Debug, Clone)]
pub struct RoundRecord {
    pub round: u32,
    pub coder_profile: String,
    pub reviewer_profile: String,
    pub coder_notes: Option<String>,
    pub verifications: Vec<VerificationRecord>,
    pub verification_passed: bool,
    pub decision: ReviewDecision,
}

#[derive(Debug, Clone)]
pub struct CollabOutcome {
    pub base_sha: String,
    pub approved_by_reviewer: bool,
    pub escalated_to_human: bool,
    pub rounds_completed: u32,
    pub rounds: Vec<RoundRecord>,
    pub extracted_patch: ExtractedPatch,
    pub review_report_markdown: String,
    pub total_wall_ms: u64,
    pub total_tokens: TokenUsage,
}

/// 单轮角色调用参数包（避免 trait 方法参数膨胀）。
pub struct RoleRunParams<'a> {
    pub handle: &'a SandboxHandle,
    pub role: &'a str,
    pub profile: &'a ParsedAgentProfile,
    pub prompt: &'a str,
    pub read_only: bool,
    pub json_schema_path: Option<&'a Path>,
    pub timeout: Duration,
    pub cancel: Option<&'a Arc<AtomicBool>>,
    pub on_stdout_line: Option<OutputLineCallback>,
    pub on_stderr_line: Option<OutputLineCallback>,
}

/// 抽象单轮角色执行器（生产态调用 `SandboxDriver + HarnessRegistry`，单测可注入 Mock）。
pub trait RoleRunner {
    fn agent_handoff_dir(&self, handle: &SandboxHandle) -> PathBuf {
        handle.handoff_dir.clone()
    }

    fn run_role(&self, params: &RoleRunParams<'_>) -> Result<ParsedTurnOutput>;

    fn run_verification(
        &self,
        handle: &SandboxHandle,
        command_line: &str,
        allow_network: bool,
        timeout: Duration,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<(bool, String)>;
}

/// 生产态角色执行器：通过 `SandboxDriver` 与 `HarnessRegistry` 驱动真实外部 CLI。
pub struct SandboxRoleRunner<'a, D: SandboxDriver> {
    pub driver: &'a D,
    pub harnesses: &'a HarnessRegistry,
    pub inside_container: bool,
}

impl<D: SandboxDriver> RoleRunner for SandboxRoleRunner<'_, D> {
    fn agent_handoff_dir(&self, handle: &SandboxHandle) -> PathBuf {
        if self.inside_container {
            PathBuf::from("/workspace/handoff")
        } else {
            handle.handoff_dir.clone()
        }
    }

    fn run_role(&self, params: &RoleRunParams<'_>) -> Result<ParsedTurnOutput> {
        let schema_str = params.json_schema_path.map(|p| {
            if self.inside_container {
                format!(
                    "/workspace/handoff/{}",
                    p.file_name().unwrap_or_default().to_string_lossy()
                )
            } else {
                p.to_string_lossy().into_owned()
            }
        });

        let mut exec_req = self.harnesses.build_exec_request(&RoleInvocationSpec {
            role: params.role.to_string(),
            profile: params.profile.clone(),
            prompt: params.prompt.to_string(),
            read_only: params.read_only,
            json_schema_path: schema_str,
            timeout: params.timeout,
            inside_container: self.inside_container,
        })?;
        exec_req.cancel = params.cancel.cloned();
        exec_req.on_stdout_line = params.on_stdout_line.clone();
        exec_req.on_stderr_line = params.on_stderr_line.clone();

        let raw_out = self.driver.exec(params.handle, &exec_req)?;
        let secrets = self.harnesses.all_secrets();
        let clean_out = SandboxExecOutput {
            stdout: redact_secrets(&raw_out.stdout, &secrets),
            stderr: redact_secrets(&raw_out.stderr, &secrets),
            ..raw_out
        };

        if clean_out.cancelled {
            return Err(Error::Other(format!(
                "角色 {} ({}) 已按取消信号中止",
                params.role, params.profile.harness
            )));
        }
        if clean_out.timed_out {
            return Err(Error::Other(format!(
                "角色 {} ({}) 执行超时 ({}ms)",
                params.role, params.profile.harness, clean_out.wall_ms
            )));
        }
        if clean_out.exit_code != Some(0) {
            let diag = if !clean_out.stderr.trim().is_empty() {
                &clean_out.stderr
            } else {
                &clean_out.stdout
            };
            return Err(Error::Other(format!(
                "角色 {} ({}) 非零退出 {:?}: {}",
                params.role,
                params.profile.harness,
                clean_out.exit_code,
                diag.chars().take(500).collect::<String>()
            )));
        }

        self.harnesses
            .parse_turn_output(&params.profile.harness, &clean_out)
    }

    fn run_verification(
        &self,
        handle: &SandboxHandle,
        command_line: &str,
        allow_network: bool,
        timeout: Duration,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<(bool, String)> {
        let (program, args) = if self.inside_container || !cfg!(windows) {
            ("sh".to_string(), vec!["-lc".into(), command_line.into()])
        } else {
            ("cmd".to_string(), vec!["/C".into(), command_line.into()])
        };
        let out = self.driver.exec(
            handle,
            &SandboxExecRequest {
                program,
                args,
                env: HashMap::new(),
                stdin: None,
                timeout,
                allow_public_network: allow_network,
                cancel: cancel.cloned(),
                on_stdout_line: None,
                on_stderr_line: None,
            },
        )?;
        if out.cancelled {
            return Err(Error::Other("验证命令已按取消信号中止".into()));
        }
        let combined = if out.stderr.trim().is_empty() {
            out.stdout
        } else if out.stdout.trim().is_empty() {
            out.stderr
        } else {
            format!("{}\n--- stderr ---\n{}", out.stdout, out.stderr)
        };
        Ok((!out.timed_out && out.exit_code == Some(0), combined))
    }
}

/// 解析角色分配（缺省回退为 `dsh:default`）。
pub fn resolve_role_profiles(spec: &CollabSpec) -> Result<(ParsedAgentProfile, ParsedAgentProfile)> {
    let mut coder_raw = None;
    let mut reviewer_raw = None;
    for assign in &spec.role_assignments {
        match assign.role.as_str() {
            "coder" => coder_raw = Some(assign.agent_profile.as_str()),
            "reviewer" => reviewer_raw = Some(assign.agent_profile.as_str()),
            _ => {}
        }
    }
    let coder = ParsedAgentProfile::parse(coder_raw.unwrap_or("dsh:default"))?;
    let reviewer =
        ParsedAgentProfile::parse(reviewer_raw.unwrap_or(coder_raw.unwrap_or("dsh:default")))?;
    Ok((coder, reviewer))
}

/// RAII 沙箱清理守卫：无论任务成功、失败、超时还是取消，一律用完即焚，绝不残留脏工作区。
struct SandboxCleanupGuard {
    root: PathBuf,
}

impl Drop for SandboxCleanupGuard {
    fn drop(&mut self) {
        if self.root.exists() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

fn remaining_step_timeout(deadline: Instant, per_turn: Duration) -> Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return Err(Error::Other("任务已达到整单总超时预算".into()));
    }
    let remaining = deadline.saturating_duration_since(now);
    Ok(remaining.min(per_turn))
}

fn add_tokens(acc: &mut TokenUsage, delta: &TokenUsage) {
    acc.input_tokens += delta.input_tokens;
    acc.output_tokens += delta.output_tokens;
    acc.thinking_tokens += delta.thinking_tokens;
    acc.cache_read_tokens += delta.cache_read_tokens;
    acc.total_tokens += delta.total_tokens;
}

/// 执行完整的「隔离原生 Git 克隆 → 串行多角色协作循环 → 原生 Git Patch 提取与增强评审报告」流程。
pub fn execute_code_task_collab<R: RoleRunner, F>(
    mandate_id: &str,
    spec: &CollabSpec,
    sandbox_root: &Path,
    timeouts: CollabTimeouts,
    runner: &R,
    cancel: Option<Arc<AtomicBool>>,
    mut on_progress: F,
) -> Result<CollabOutcome>
where
    F: FnMut(String),
{
    let is_cancelled = || cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed));
    let started = Instant::now();
    let deadline = started + timeouts.total;
    let (coder_profile, reviewer_profile) = resolve_role_profiles(spec)?;
    let max_rounds = spec.max_rounds.clamp(1, 10);

    let short_id: String = mandate_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(12)
        .collect();
    let sandbox_id = format!(
        "code-{}-{}",
        if short_id.is_empty() { "task" } else { &short_id },
        &uuid::Uuid::new_v4().to_string()[..8]
    );
    let sandbox_dir = sandbox_root.join(&sandbox_id);
    let _cleanup = SandboxCleanupGuard {
        root: sandbox_dir.clone(),
    };

    on_progress(format!(
        "Preparing isolated Git workspace for {} @ {}",
        spec.repo_url, spec.base_ref
    ));
    let workspace_dir = sandbox_dir.join("workspace");
    let base_sha = prepare_isolated_repo(&spec.repo_url, &spec.base_ref, &workspace_dir)?;
    let handle = allocate_sandbox_handle(sandbox_root, &sandbox_id, base_sha.clone())?;

    // 写入任务书与 Reviewer JSON Schema
    let mission_md = format!(
        "# Mission\n\n- Mandate: `{mandate_id}`\n- Repo: `{}`\n- Base Ref: `{}` (`{base_sha}`)\n\n## Goal\n\n{}\n",
        spec.repo_url, spec.base_ref, spec.goal_summary
    );
    fs::write(handle.handoff_dir.join("mission.md"), &mission_md)?;
    let schema_path = handle.handoff_dir.join("review.schema.json");
    fs::write(&schema_path, REVIEW_JSON_SCHEMA)?;
    let agent_handoff = runner.agent_handoff_dir(&handle);

    let mut rounds = Vec::new();
    let mut prev_blocking_issues: Vec<String> = Vec::new();
    let mut approved_by_reviewer = false;
    let mut escalated_to_human = false;
    let mut total_tokens = TokenUsage::default();

    for round in 1..=max_rounds {
        if is_cancelled() {
            return Err(Error::Other("任务已收到控制面取消信号".into()));
        }
        let coder_label = coder_profile.display_label();
        let reviewer_label = reviewer_profile.display_label();

        // 1. Coder 回合
        let step_timeout = remaining_step_timeout(deadline, timeouts.per_turn)?;
        on_progress(format!(
            "Round {round}/{max_rounds}: running coder ({coder_label})"
        ));
        let coder_notes_filename = format!("round-{round}-coder.md");
        let host_coder_notes = handle.handoff_dir.join(&coder_notes_filename);
        let agent_coder_notes = format_agent_handoff_path(&agent_handoff, &coder_notes_filename);
        let coder_prompt = build_coder_prompt(
            &spec.goal_summary,
            round,
            &prev_blocking_issues,
            &agent_coder_notes,
        );
        let coder_out = runner.run_role(&RoleRunParams {
            handle: &handle,
            role: "coder",
            profile: &coder_profile,
            prompt: &coder_prompt,
            read_only: false,
            json_schema_path: None,
            timeout: step_timeout,
            cancel: cancel.as_ref(),
            on_stdout_line: None,
            on_stderr_line: None,
        })?;
        if let Some(u) = &coder_out.token_usage {
            add_tokens(&mut total_tokens, u);
        }

        // 记录本轮轻量检查点 commit（便于 Reviewer 对比增量）
        let _ = commit_round_checkpoint(&handle.workspace_dir, round);

        let coder_notes = fs::read_to_string(&host_coder_notes)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let t = coder_out.final_text.trim();
                (!t.is_empty()).then(|| t.to_string())
            });

        // 2. 验证命令回合
        let mut verification_passed = true;
        let mut verifications = Vec::new();
        let mut verify_log = String::new();
        for cmd_str in &spec.verification_commands {
            if is_cancelled() {
                return Err(Error::Other("任务已收到控制面取消信号".into()));
            }
            let verify_timeout = remaining_step_timeout(deadline, timeouts.per_turn)?;
            on_progress(format!(
                "Round {round}/{max_rounds}: running verification `{cmd_str}`"
            ));
            let (ok, out) = runner.run_verification(
                &handle,
                cmd_str,
                spec.verify_allow_network,
                verify_timeout,
                cancel.as_ref(),
            )?;
            verify_log.push_str(&format!("$ {cmd_str}\n[ok={ok}]\n{out}\n"));
            verifications.push(VerificationRecord {
                command: cmd_str.clone(),
                passed: ok,
                output_tail: tail_lines(&out, 30, 2000),
            });
            if !ok {
                verification_passed = false;
            }
        }
        if !verify_log.is_empty() {
            fs::write(
                handle.handoff_dir.join(format!("round-{round}-verify.log")),
                &verify_log,
            )?;
        }

        if is_cancelled() {
            return Err(Error::Other("任务已收到控制面取消信号".into()));
        }

        // 3. Reviewer 回合（只读权限 + JSON Schema 约束）
        let review_timeout = remaining_step_timeout(deadline, timeouts.per_turn)?;
        on_progress(format!(
            "Round {round}/{max_rounds}: running reviewer ({reviewer_label})"
        ));
        let review_filename = format!("round-{round}-review.json");
        let host_review_path = handle.handoff_dir.join(&review_filename);
        let agent_review_path = format_agent_handoff_path(&agent_handoff, &review_filename);
        let reviewer_prompt = build_reviewer_prompt(
            &spec.goal_summary,
            &handle.base_sha,
            round,
            verification_passed,
            &agent_review_path,
        );
        let reviewer_out = runner.run_role(&RoleRunParams {
            handle: &handle,
            role: "reviewer",
            profile: &reviewer_profile,
            prompt: &reviewer_prompt,
            read_only: true,
            json_schema_path: Some(&schema_path),
            timeout: review_timeout,
            cancel: cancel.as_ref(),
            on_stdout_line: None,
            on_stderr_line: None,
        })?;
        if let Some(u) = &reviewer_out.token_usage {
            add_tokens(&mut total_tokens, u);
        }

        let decision = parse_review_decision(&host_review_path, &reviewer_out)?;
        on_progress(format!(
            "Round {round}/{max_rounds}: reviewer verdict = {:?} ({})",
            decision.verdict, decision.summary
        ));

        let verdict = decision.verdict.clone();
        prev_blocking_issues = decision.blocking_issues.clone();
        rounds.push(RoundRecord {
            round,
            coder_profile: coder_label,
            reviewer_profile: reviewer_label,
            coder_notes,
            verifications,
            verification_passed,
            decision,
        });

        match verdict {
            ReviewVerdict::Approve => {
                approved_by_reviewer = true;
                break;
            }
            ReviewVerdict::EscalateHuman => {
                escalated_to_human = true;
                break;
            }
            ReviewVerdict::RequestChanges => {
                if round == max_rounds {
                    escalated_to_human = true;
                }
            }
        }
    }

    // 4. 基于原生 Git 提取最终补丁与变更统计
    on_progress("Extracting unified patch via hardened native Git".into());
    let extracted_patch = extract_git_diff(
        &handle.workspace_dir,
        &handle.base_sha,
        &DiffOptions {
            allow_binary: spec.allow_binary_patch,
            ..Default::default()
        },
    )?;
    let review_report_markdown = render_review_report_markdown(
        mandate_id,
        spec,
        &base_sha,
        &rounds,
        &extracted_patch,
        approved_by_reviewer,
        escalated_to_human,
        &total_tokens,
    );

    Ok(CollabOutcome {
        base_sha,
        approved_by_reviewer,
        escalated_to_human,
        rounds_completed: rounds.len() as u32,
        rounds,
        extracted_patch,
        review_report_markdown,
        total_wall_ms: started.elapsed().as_millis() as u64,
        total_tokens,
    })
}

fn format_agent_handoff_path(agent_handoff_dir: &Path, filename: &str) -> String {
    let joined = agent_handoff_dir
        .join(filename)
        .to_string_lossy()
        .into_owned();
    if agent_handoff_dir.starts_with("/") {
        joined.replace('\\', "/")
    } else {
        joined
    }
}

fn build_coder_prompt(
    goal: &str,
    round: u32,
    prev_blocking_issues: &[String],
    agent_coder_notes_path: &str,
) -> String {
    let mut p = format!(
        "You are the CODER role (round {round}).\n\
         Goal:\n{goal}\n\n\
         Edit files in the workspace repository cleanly, run relevant checks, and write a brief summary of your changes to `{agent_coder_notes_path}`.\n",
    );
    if !prev_blocking_issues.is_empty() {
        p.push_str("\nAddress ALL blocking issues raised by the reviewer in the previous round:\n");
        for (i, issue) in prev_blocking_issues.iter().enumerate() {
            p.push_str(&format!("{}. {issue}\n", i + 1));
        }
    }
    p
}

fn build_reviewer_prompt(
    goal: &str,
    base_sha: &str,
    round: u32,
    verification_passed: bool,
    agent_review_json_path: &str,
) -> String {
    format!(
        "You are the REVIEWER role (round {round}, read-only).\n\
         Goal:\n{goal}\n\
         Baseline commit: `{base_sha}`\n\
         Automated verification passed: {verification_passed}\n\n\
         Inspect `git diff {base_sha}` and any verification logs in the handoff directory. \
         Do NOT modify repository source files. Output STRICT JSON matching the review schema \
         (verdict: APPROVE | REQUEST_CHANGES | ESCALATE_HUMAN, summary, blocking_issues, evidence_anchors). \
         If writable, you may also save the JSON to `{agent_review_json_path}`, and ALWAYS emit the JSON as your final response.\n",
    )
}

fn strip_code_fences(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("```json")
        && let Some(inner) = rest.strip_suffix("```")
    {
        return inner.trim();
    }
    if let Some(rest) = trimmed.strip_prefix("```")
        && let Some(inner) = rest.strip_suffix("```")
    {
        return inner.trim();
    }
    trimmed
}

fn try_extract_review_from_value(val: &Value) -> Option<ReviewDecision> {
    if let Ok(direct) = serde_json::from_value::<ReviewDecision>(val.clone()) {
        return Some(direct);
    }
    for key in [
        "structured_output",
        "result",
        "response",
        "output",
        "text",
        "content",
        "final_message",
    ] {
        if let Some(field) = val.get(key) {
            if let Some(s) = field.as_str() {
                let cleaned = strip_code_fences(s);
                if let Ok(d) = serde_json::from_str::<ReviewDecision>(cleaned) {
                    return Some(d);
                }
            } else if let Some(d) = try_extract_review_from_value(field) {
                return Some(d);
            }
        }
    }
    if let Some(msg) = val.get("message")
        && let Some(d) = try_extract_review_from_value(msg)
    {
        return Some(d);
    }
    None
}

/// 按优先级解析 Reviewer 结构化裁决：
/// 1. Harness 原生结构化 JSON（如 `agy --json-schema` 的 `result.structured_output`）；
/// 2. 宿主机落盘文件 `round-N-review.json`（兼容主动写文件的 Harness）；
/// 3. Harness 终态文本 `final_text`（直解或剥离 Markdown 代码围栏/NDJSON 回退）。
pub fn parse_review_decision(
    review_file: &Path,
    turn_output: &ParsedTurnOutput,
) -> Result<ReviewDecision> {
    if let Some(structured) = &turn_output.structured_json
        && let Some(decision) = try_extract_review_from_value(structured)
    {
        return Ok(decision);
    }

    if review_file.is_file() {
        let raw = fs::read_to_string(review_file)?;
        return serde_json::from_str::<ReviewDecision>(strip_code_fences(&raw)).map_err(|e| {
            Error::Config(format!(
                "Reviewer 写入的 {} 不符合结构化 JSON 协议：{e}",
                review_file.display()
            ))
        });
    }

    let trimmed = strip_code_fences(&turn_output.final_text);
    if let Ok(direct) = serde_json::from_str::<ReviewDecision>(trimmed) {
        return Ok(direct);
    }

    // 尝试从混排文本中提取最后一个完整 JSON 对象块，或反向扫描 NDJSON 行
    for line in turn_output.final_text.lines().rev() {
        let l = line.trim();
        if !l.starts_with('{') {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(l)
            && let Some(decision) = try_extract_review_from_value(&val)
        {
            return Ok(decision);
        }
    }

    if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}'))
        && start < end
        && let Ok(d) = serde_json::from_str::<ReviewDecision>(&trimmed[start..=end])
    {
        return Ok(d);
    }

    Err(Error::Config(
        "Reviewer 未输出合法的 ReviewDecision JSON（structured_output / review 文件 / final_text 均未命中）".into(),
    ))
}

fn tail_lines(text: &str, max_lines: usize, max_chars: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    let joined = lines[start..].join("\n");
    if joined.chars().count() <= max_chars {
        joined
    } else {
        let skip = joined.chars().count() - max_chars;
        format!("…\n{}", joined.chars().skip(skip).collect::<String>())
    }
}

#[allow(clippy::too_many_arguments)]
fn render_review_report_markdown(
    mandate_id: &str,
    spec: &CollabSpec,
    base_sha: &str,
    rounds: &[RoundRecord],
    patch: &ExtractedPatch,
    approved: bool,
    escalated: bool,
    total_tokens: &TokenUsage,
) -> String {
    let verdict_status = if approved {
        "APPROVE"
    } else if escalated {
        "ESCALATE_HUMAN"
    } else {
        "REQUEST_CHANGES"
    };

    let mut md = format!(
        "# Multi-Role Code Review Report\n\n\
         - **Mandate**: `{mandate_id}`\n\
         - **Repository**: `{}` (`{}` @ `{}`)\n\
         - **Final Verdict**: `{verdict_status}` (approved=`{approved}`)\n\
         - **Diff Summary**: {} file(s), `+{}` / `-{}` lines, {} bytes, binary=`{}`\n\
         - **Patch SHA-256**: `{}`\n",
        spec.repo_url,
        spec.base_ref,
        &base_sha[..base_sha.len().min(12)],
        patch.file_stats.len(),
        patch.total_insertions(),
        patch.total_deletions(),
        patch.bytes_len,
        patch.has_binary,
        patch.sha256_hex
    );

    if total_tokens.total_tokens > 0 {
        md.push_str(&format!(
            "- **Token Usage**: total={} (input={}, output={}, thinking={}, cache_read={})\n",
            total_tokens.total_tokens,
            total_tokens.input_tokens,
            total_tokens.output_tokens,
            total_tokens.thinking_tokens,
            total_tokens.cache_read_tokens
        ));
    }
    md.push('\n');

    // 删除文件置顶高亮，防误删
    let deleted = patch.deleted_files();
    if !deleted.is_empty() {
        md.push_str("> [!WARNING]\n> **Deleted Files Detected** — please verify none were removed unintentionally:\n");
        for f in deleted {
            md.push_str(&format!("> - `{}`\n", f.path));
        }
        md.push('\n');
    }

    // 结构化文件变更表
    md.push_str("## Changed Files\n\n");
    if patch.file_stats.is_empty() {
        md.push_str("_(No file changes)_\n\n");
    } else {
        md.push_str("| Status | Path | Lines (+/-) | Binary |\n| :--- | :--- | ---: | :---: |\n");
        for f in &patch.file_stats {
            let path_cell = match (&f.old_path, f.kind) {
                (Some(old), FileChangeKind::Renamed) => format!("`{old}` → `{}`", f.path),
                _ => format!("`{}`", f.path),
            };
            let lines_cell = if f.is_binary {
                "binary".to_string()
            } else {
                format!(
                    "+{} / -{}",
                    f.insertions.unwrap_or(0),
                    f.deletions.unwrap_or(0)
                )
            };
            let bin_cell = if f.is_binary { "yes" } else { "no" };
            md.push_str(&format!(
                "| `{}` | {} | {} | {} |\n",
                f.kind.label(),
                path_cell,
                lines_cell,
                bin_cell
            ));
        }
        md.push('\n');
    }

    // 轮次明细（含验证失败尾部、evidence_anchors 与 Coder 摘要）
    md.push_str("## Rounds\n\n");
    for r in rounds {
        md.push_str(&format!(
            "### Round {} (`coder={}` -> `reviewer={}`)\n\
             - **Verification Passed**: `{}`\n\
             - **Verdict**: `{:?}`\n\
             - **Summary**: {}\n",
            r.round,
            r.coder_profile,
            r.reviewer_profile,
            r.verification_passed,
            r.decision.verdict,
            r.decision.summary
        ));

        if !r.decision.blocking_issues.is_empty() {
            md.push_str("- **Blocking Issues**:\n");
            for issue in &r.decision.blocking_issues {
                md.push_str(&format!("  - {issue}\n"));
            }
        }

        if !r.decision.evidence_anchors.is_empty() {
            md.push_str("- **Evidence Anchors**:\n");
            for ev in &r.decision.evidence_anchors {
                let loc = match (ev.line_start, ev.line_end) {
                    (Some(s), Some(e)) => format!("{}:L{s}-L{e}", ev.path),
                    (Some(s), None) => format!("{}:L{s}", ev.path),
                    _ => ev.path.clone(),
                };
                md.push_str(&format!("  - `{loc}`: `{}`\n", ev.excerpt.trim()));
            }
        }

        if !r.verifications.is_empty() {
            md.push_str("- **Verification Commands**:\n");
            for v in &r.verifications {
                let badge = if v.passed { "PASS" } else { "FAIL" };
                md.push_str(&format!("  - [{badge}] `{}`\n", v.command));
                if !v.passed && !v.output_tail.trim().is_empty() {
                    md.push_str("    ```text\n");
                    for line in v.output_tail.lines() {
                        md.push_str(&format!("    {line}\n"));
                    }
                    md.push_str("    ```\n");
                }
            }
        }

        if let Some(notes) = &r.coder_notes {
            let trimmed: String = notes.chars().take(1500).collect();
            md.push_str("- **Coder Notes**:\n\n");
            for line in trimmed.lines() {
                md.push_str(&format!("  > {line}\n"));
            }
        }
        md.push('\n');
    }

    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use crate::patch_guard::hardened_git_command;

    struct FakeCollabRunner {
        approve_on_round: u32,
        coder_calls: AtomicU32,
    }

    impl RoleRunner for FakeCollabRunner {
        fn run_role(&self, params: &RoleRunParams<'_>) -> Result<ParsedTurnOutput> {
            match params.role {
                "coder" => {
                    let round = self.coder_calls.fetch_add(1, Ordering::SeqCst) + 1;
                    assert_eq!(params.profile.harness, "agy");
                    assert_eq!(params.profile.model.as_deref(), Some("helium"));
                    assert!(!params.read_only);
                    let content = if round == 1 {
                        "fn answer() -> i32 { 41 }\n"
                    } else {
                        "fn answer() -> i32 { 42 }\n"
                    };
                    fs::write(params.handle.workspace_dir.join("lib.rs"), content)?;
                    fs::write(
                        params.handle.handoff_dir.join(format!("round-{round}-coder.md")),
                        format!("Implemented answer() in round {round}"),
                    )?;
                    Ok(ParsedTurnOutput {
                        final_text: format!("coder round {round} done"),
                        token_usage: Some(TokenUsage {
                            input_tokens: 100,
                            output_tokens: 20,
                            total_tokens: 120,
                            ..Default::default()
                        }),
                        ..Default::default()
                    })
                }
                "reviewer" => {
                    let round = self.coder_calls.load(Ordering::SeqCst);
                    assert_eq!(params.profile.harness, "agy");
                    assert_eq!(params.profile.model.as_deref(), Some("neon"));
                    assert!(params.read_only);
                    let decision = if round >= self.approve_on_round {
                        ReviewDecision {
                            verdict: ReviewVerdict::Approve,
                            summary: "Returns 42 as expected".into(),
                            blocking_issues: vec![],
                            evidence_anchors: vec![ReviewEvidence {
                                path: "lib.rs".into(),
                                line_start: Some(1),
                                line_end: Some(1),
                                excerpt: "fn answer() -> i32 { 42 }".into(),
                            }],
                        }
                    } else {
                        ReviewDecision {
                            verdict: ReviewVerdict::RequestChanges,
                            summary: "Off by one: returns 41 instead of 42".into(),
                            blocking_issues: vec!["Fix return value from 41 to 42".into()],
                            evidence_anchors: vec![],
                        }
                    };
                    let val = serde_json::to_value(&decision)?;
                    Ok(ParsedTurnOutput {
                        final_text: serde_json::to_string(&decision)?,
                        structured_json: Some(val),
                        token_usage: Some(TokenUsage {
                            input_tokens: 50,
                            output_tokens: 10,
                            total_tokens: 60,
                            ..Default::default()
                        }),
                        ..Default::default()
                    })
                }
                other => Err(Error::Config(format!("unknown role {other}"))),
            }
        }

        fn run_verification(
            &self,
            _handle: &SandboxHandle,
            _command_line: &str,
            _allow_network: bool,
            _timeout: Duration,
            _cancel: Option<&Arc<AtomicBool>>,
        ) -> Result<(bool, String)> {
            Ok((true, "tests ok".into()))
        }
    }

    fn create_local_source_repo(root: &Path) -> PathBuf {
        let src = root.join("origin-repo");
        fs::create_dir_all(&src).unwrap();
        assert!(
            hardened_git_command(Some(&src))
                .args(["init", "-b", "master"])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            hardened_git_command(Some(&src))
                .args(["config", "user.name", "tester"])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            hardened_git_command(Some(&src))
                .args(["config", "user.email", "t@local"])
                .output()
                .unwrap()
                .status
                .success()
        );
        fs::write(src.join("lib.rs"), "fn answer() -> i32 { 0 }\n").unwrap();
        assert!(
            hardened_git_command(Some(&src))
                .args(["add", "-A"])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            hardened_git_command(Some(&src))
                .args(["commit", "-m", "init"])
                .output()
                .unwrap()
                .status
                .success()
        );
        src
    }

    #[test]
    fn 同harness双模型角色接力两轮修复并通过审查() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp")
            .join(format!("collab-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let repo = create_local_source_repo(&root);

        let spec = CollabSpec {
            repo_url: repo.to_string_lossy().into_owned(),
            base_ref: "master".into(),
            goal_summary: "Make answer() return 42".into(),
            role_assignments: vec![
                RoleAssignmentSpec {
                    role: "coder".into(),
                    agent_profile: "agy:helium".into(),
                },
                RoleAssignmentSpec {
                    role: "reviewer".into(),
                    agent_profile: "agy:neon".into(),
                },
            ],
            max_rounds: 3,
            verification_commands: vec!["echo ok".into()],
            allow_binary_patch: false,
            verify_allow_network: false,
        };

        let runner = FakeCollabRunner {
            approve_on_round: 2,
            coder_calls: AtomicU32::new(0),
        };
        let mut events = Vec::new();
        let outcome = execute_code_task_collab(
            "11111111-1111-4111-8111-111111111111",
            &spec,
            &root.join("sandboxes"),
            CollabTimeouts::new(Duration::from_secs(30), Duration::from_secs(120)),
            &runner,
            None,
            |msg| events.push(msg),
        )
        .unwrap();

        assert!(outcome.approved_by_reviewer);
        assert!(!outcome.escalated_to_human);
        assert_eq!(outcome.rounds_completed, 2);
        assert_eq!(outcome.extracted_patch.changed_files, vec!["lib.rs"]);
        assert!(
            outcome
                .extracted_patch
                .unified_diff
                .contains("+fn answer() -> i32 { 42 }")
        );
        assert!(outcome.review_report_markdown.contains("Evidence Anchors"));
        assert!(outcome.review_report_markdown.contains("lib.rs:L1-L1"));
        assert!(outcome.review_report_markdown.contains("Coder Notes"));
        assert_eq!(outcome.total_tokens.total_tokens, 360);
        assert!(!events.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn 超过最大轮次自动熔断并升级人工审批() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp")
            .join(format!("collab-cap-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let repo = create_local_source_repo(&root);

        let spec = CollabSpec {
            repo_url: repo.to_string_lossy().into_owned(),
            base_ref: "master".into(),
            goal_summary: "Never approved".into(),
            role_assignments: vec![
                RoleAssignmentSpec {
                    role: "coder".into(),
                    agent_profile: "agy:helium".into(),
                },
                RoleAssignmentSpec {
                    role: "reviewer".into(),
                    agent_profile: "agy:neon".into(),
                },
            ],
            max_rounds: 2,
            ..Default::default()
        };

        let runner = FakeCollabRunner {
            approve_on_round: 99,
            coder_calls: AtomicU32::new(0),
        };
        let outcome = execute_code_task_collab(
            "22222222-2222-4222-8222-222222222222",
            &spec,
            &root.join("sandboxes"),
            CollabTimeouts::new(Duration::from_secs(30), Duration::from_secs(120)),
            &runner,
            None,
            |_| {},
        )
        .unwrap();

        assert!(!outcome.approved_by_reviewer);
        assert!(outcome.escalated_to_human);
        assert_eq!(outcome.rounds_completed, 2);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn docker路径映射与结构化输出回退解析及增强报告渲染生效() {
        let p = format_agent_handoff_path(Path::new("/workspace/handoff"), "round-1-review.json");
        assert_eq!(p, "/workspace/handoff/round-1-review.json");

        // 1. 优先命中 agy structured_output
        let missing = Path::new("does-not-exist-round-1-review.json");
        let parsed_structured = parse_review_decision(
            missing,
            &ParsedTurnOutput {
                final_text: String::new(),
                structured_json: Some(serde_json::json!({
                    "verdict": "APPROVE",
                    "summary": "Clean structured diff",
                    "blocking_issues": []
                })),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(parsed_structured.verdict, ReviewVerdict::Approve);

        // 2. 回退解析带围栏的 final_text
        let parsed_text = parse_review_decision(
            missing,
            &ParsedTurnOutput {
                final_text: "```json\n{\"verdict\":\"ESCALATE_HUMAN\",\"summary\":\"Ambiguous spec\",\"blocking_issues\":[\"Need PM decision\"]}\n```".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(parsed_text.verdict, ReviewVerdict::EscalateHuman);

        // 3. 验证删除文件告警与失败验证日志渲染
        let patch = ExtractedPatch {
            unified_diff: String::new(),
            sha256_hex: "abc123".into(),
            changed_files: vec!["old.rs".into()],
            file_stats: vec![crate::patch_guard::FileChangeStat {
                path: "old.rs".into(),
                old_path: None,
                kind: FileChangeKind::Deleted,
                is_binary: false,
                insertions: Some(0),
                deletions: Some(42),
            }],
            bytes_len: 100,
            has_binary: false,
        };
        let rounds = vec![RoundRecord {
            round: 1,
            coder_profile: "agy:helium".into(),
            reviewer_profile: "agy:neon".into(),
            coder_notes: Some("Removed old module".into()),
            verifications: vec![VerificationRecord {
                command: "cargo test".into(),
                passed: false,
                output_tail: "test failed: assertion left != right".into(),
            }],
            verification_passed: false,
            decision: ReviewDecision {
                verdict: ReviewVerdict::EscalateHuman,
                summary: "Needs confirmation".into(),
                blocking_issues: vec!["Verify deletion".into()],
                evidence_anchors: vec![ReviewEvidence {
                    path: "old.rs".into(),
                    line_start: Some(1),
                    line_end: Some(10),
                    excerpt: "fn legacy()".into(),
                }],
            },
        }];
        let md = render_review_report_markdown(
            "m-1",
            &CollabSpec::default(),
            "deadbeef12345678",
            &rounds,
            &patch,
            false,
            true,
            &TokenUsage::default(),
        );
        assert!(md.contains("Deleted Files Detected"));
        assert!(md.contains("`old.rs`"));
        assert!(md.contains("[FAIL] `cargo test`"));
        assert!(md.contains("assertion left != right"));
        assert!(md.contains("old.rs:L1-L10"));
    }
}
