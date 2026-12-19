//! M1.2 容器/沙箱内多角色协作编排器（`RoleCollabEngine`）：
//!
//! - 串行轮次接力（Round 1..=max_rounds）：`coder` → 可选验证命令 → `reviewer`；
//! - 同 Harness 多模型分角色（如 `agy:helium` coder + `agy:neon` reviewer）与跨 Harness 协作
//!   （如 `dsh` coder + `agy:neon` reviewer）统一走一套角色编排协议；
//! - Reviewer 强制输出结构化 JSON（`APPROVE` / `REQUEST_CHANGES` / `ESCALATE_HUMAN`），
//!   达到 `max_rounds` 或超时立即熔断打包 diff 与评审记录进入 `giftia` 人工接管。

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use yezelhlev::ordo::orgy::v1::CodeTaskSpec;

use crate::error::{Error, Result};
use crate::harness::{HarnessRegistry, ParsedAgentProfile, RoleInvocationSpec, redact_secrets};
use crate::patch_guard::{
    DEFAULT_MAX_PATCH_BYTES, ExtractedPatch, extract_tainted_diff,
    prepare_isolated_repo_snapshots,
};
use crate::runtime::{SandboxDriver, SandboxExecRequest, SandboxHandle};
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
pub struct RoundRecord {
    pub round: u32,
    pub coder_profile: String,
    pub reviewer_profile: String,
    pub verification_passed: bool,
    pub decision: ReviewDecision,
}

#[derive(Debug, Clone)]
pub struct CollabOutcome {
    pub approved_by_reviewer: bool,
    pub escalated_to_human: bool,
    pub rounds_completed: u32,
    pub rounds: Vec<RoundRecord>,
    pub extracted_patch: ExtractedPatch,
    pub review_report_markdown: String,
    pub total_wall_ms: u64,
}

/// 抽象单轮角色执行器（生产态调用 `SandboxDriver + HarnessRegistry`，单测可注入确定性 Mock）。
pub trait RoleRunner {
    fn run_role(
        &self,
        handle: &SandboxHandle,
        role: &str,
        profile: &ParsedAgentProfile,
        prompt: &str,
        json_schema_path: Option<&Path>,
        timeout: Duration,
    ) -> Result<String>;

    fn run_verification(&self, handle: &SandboxHandle, command_line: &str, timeout: Duration)
        -> Result<(bool, String)>;
}

/// 生产态角色执行器：通过 `SandboxDriver` 与 `HarnessRegistry` 驱动真实的 `dsh` / `agy` CLI。
pub struct SandboxRoleRunner<'a, D: SandboxDriver> {
    pub driver: &'a D,
    pub harnesses: &'a HarnessRegistry,
    pub inside_container: bool,
}

impl<D: SandboxDriver> RoleRunner for SandboxRoleRunner<'_, D> {
    fn run_role(
        &self,
        handle: &SandboxHandle,
        role: &str,
        profile: &ParsedAgentProfile,
        prompt: &str,
        json_schema_path: Option<&Path>,
        timeout: Duration,
    ) -> Result<String> {
        let schema_str = json_schema_path.map(|p| {
            if self.inside_container {
                format!(
                    "/workspace/handoff/{}",
                    p.file_name().unwrap_or_default().to_string_lossy()
                )
            } else {
                p.to_string_lossy().into_owned()
            }
        });

        let exec_req = self.harnesses.build_exec_request(&RoleInvocationSpec {
            role: role.to_string(),
            profile: profile.clone(),
            prompt: prompt.to_string(),
            json_schema_path: schema_str,
            timeout,
            inside_container: self.inside_container,
        })?;

        let out = self.driver.exec(handle, &exec_req)?;
        let secrets = self.harnesses.all_secrets();
        let clean_out = redact_secrets(&out.stdout, &secrets);

        if out.timed_out {
            return Err(Error::Other(format!(
                "角色 {role} ({}) 执行超时 ({}ms)",
                profile.harness, out.wall_ms
            )));
        }
        if out.exit_code != Some(0) {
            return Err(Error::Other(format!(
                "角色 {role} ({}) 非零退出 {:?}: {}",
                profile.harness,
                out.exit_code,
                clean_out.chars().take(500).collect::<String>()
            )));
        }
        Ok(clean_out)
    }

    fn run_verification(
        &self,
        handle: &SandboxHandle,
        command_line: &str,
        timeout: Duration,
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
                allow_public_network: false, // 验证阶段默认断网执行
            },
        )?;
        Ok((!out.timed_out && out.exit_code == Some(0), out.stdout))
    }
}

/// 解析 `CodeTaskSpec` 中的角色分配（缺省回退为 `dsh:default`）。
pub fn resolve_role_profiles(spec: &CodeTaskSpec) -> Result<(ParsedAgentProfile, ParsedAgentProfile)> {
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
    let reviewer = ParsedAgentProfile::parse(reviewer_raw.unwrap_or(coder_raw.unwrap_or("dsh:default")))?;
    Ok((coder, reviewer))
}

/// 执行完整的「隔离快照 → 串行多角色协作循环 → 零 `.git` 纯目录 Patch 提取」流程。
pub fn execute_code_task_collab<R: RoleRunner, F>(
    mandate_id: &str,
    spec: &CodeTaskSpec,
    sandbox_root: &Path,
    per_turn_timeout: Duration,
    runner: &R,
    mut on_progress: F,
) -> Result<CollabOutcome>
where
    F: FnMut(String),
{
    let started = Instant::now();
    let (coder_profile, reviewer_profile) = resolve_role_profiles(spec)?;
    let max_rounds = spec.max_rounds.unwrap_or(3).clamp(1, 10);

    let sandbox_id = format!("code-{}", &mandate_id[..mandate_id.len().min(12)]);
    let handle = allocate_sandbox_handle(sandbox_root, &sandbox_id)?;
    let host_staging = sandbox_root.join(format!("{sandbox_id}-staging"));

    on_progress(format!(
        "Preparing clean .git-free snapshot for {} @ {}",
        spec.repo_url, spec.base_ref
    ));
    prepare_isolated_repo_snapshots(
        &spec.repo_url,
        &spec.base_ref,
        &host_staging,
        &handle.clean_baseline_dir,
        &handle.workspace_dir,
        true,
    )?;

    // 写入任务书与 Reviewer JSON Schema
    let mission_md = format!(
        "# Mission\n\n- Mandate: `{mandate_id}`\n- Repo: `{}`\n- Base Ref: `{}`\n\n## Goal\n\n{}\n",
        spec.repo_url, spec.base_ref, spec.goal_summary
    );
    fs::write(handle.handoff_dir.join("mission.md"), &mission_md)?;
    let schema_path = handle.handoff_dir.join("review.schema.json");
    fs::write(&schema_path, REVIEW_JSON_SCHEMA)?;

    let mut rounds = Vec::new();
    let mut prev_blocking_issues: Vec<String> = Vec::new();
    let mut approved_by_reviewer = false;
    let mut escalated_to_human = false;

    for round in 1..=max_rounds {
        let coder_label = format_profile(&coder_profile);
        let reviewer_label = format_profile(&reviewer_profile);

        on_progress(format!(
            "Round {round}/{max_rounds}: running coder ({coder_label})"
        ));
        let coder_prompt = build_coder_prompt(
            &spec.goal_summary,
            round,
            &prev_blocking_issues,
            &handle.handoff_dir.join(format!("round-{round}-coder.md")),
        );
        let _coder_stdout =
            runner.run_role(&handle, "coder", &coder_profile, &coder_prompt, None, per_turn_timeout)?;

        // 运行人类指定的可选验证命令（断网沙箱）
        let mut verification_passed = true;
        let mut verify_log = String::new();
        for cmd_str in &spec.verification_commands {
            on_progress(format!(
                "Round {round}/{max_rounds}: running verification `{cmd_str}`"
            ));
            let (ok, out) = runner.run_verification(&handle, cmd_str, per_turn_timeout)?;
            verify_log.push_str(&format!("$ {cmd_str}\n[ok={ok}]\n{out}\n"));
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

        // 运行 Reviewer 并强制解析结构化评审结论
        on_progress(format!(
            "Round {round}/{max_rounds}: running reviewer ({reviewer_label})"
        ));
        let review_json_path = handle.handoff_dir.join(format!("round-{round}-review.json"));
        let reviewer_prompt = build_reviewer_prompt(
            &spec.goal_summary,
            round,
            verification_passed,
            &review_json_path,
        );
        let reviewer_stdout = runner.run_role(
            &handle,
            "reviewer",
            &reviewer_profile,
            &reviewer_prompt,
            Some(&schema_path),
            per_turn_timeout,
        )?;

        let decision = load_or_parse_review_decision(&review_json_path, &reviewer_stdout)?;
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

    // 零 .git 解析提取污点区纯目录 Diff
    on_progress("Extracting .git-free unified patch from sandbox workspace".into());
    let extracted_patch = extract_tainted_diff(
        &handle.clean_baseline_dir,
        &handle.workspace_dir,
        DEFAULT_MAX_PATCH_BYTES,
    )?;
    let review_report_markdown =
        render_review_report_markdown(mandate_id, spec, &rounds, &extracted_patch, approved_by_reviewer);

    // 立即回收整个沙箱目录
    if let Some(parent) = handle.workspace_dir.parent() {
        let _ = fs::remove_dir_all(parent);
    }

    Ok(CollabOutcome {
        approved_by_reviewer,
        escalated_to_human,
        rounds_completed: rounds.len() as u32,
        rounds,
        extracted_patch,
        review_report_markdown,
        total_wall_ms: started.elapsed().as_millis() as u64,
    })
}

fn format_profile(p: &ParsedAgentProfile) -> String {
    match (&p.model, &p.effort) {
        (Some(m), Some(e)) => format!("{}:{m}:{e}", p.harness),
        (Some(m), None) => format!("{}:{m}", p.harness),
        _ => p.harness.clone(),
    }
}

fn build_coder_prompt(
    goal: &str,
    round: u32,
    prev_blocking_issues: &[String],
    coder_notes_path: &Path,
) -> String {
    let mut p = format!(
        "You are the CODER role (round {round}).\n\
         Goal:\n{goal}\n\n\
         Edit files in the workspace repository cleanly, run relevant checks, and write a brief summary of your changes to `{}`.\n",
        coder_notes_path.display()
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
    round: u32,
    verification_passed: bool,
    review_json_path: &Path,
) -> String {
    format!(
        "You are the REVIEWER role (round {round}).\n\
         Goal:\n{goal}\n\
         Automated verification passed: {verification_passed}\n\n\
         Inspect the git diff and verification logs in the workspace. Output STRICT JSON matching the review schema \
         (verdict: APPROVE | REQUEST_CHANGES | ESCALATE_HUMAN, summary, blocking_issues, evidence_anchors) \
         and write it to `{}`.\n",
        review_json_path.display()
    )
}

fn load_or_parse_review_decision(review_file: &Path, fallback_stdout: &str) -> Result<ReviewDecision> {
    if review_file.is_file() {
        let raw = fs::read_to_string(review_file)?;
        return serde_json::from_str::<ReviewDecision>(&raw).map_err(|e| {
            Error::Config(format!(
                "Reviewer 写入的 {} 不符合结构化 JSON 协议：{e}",
                review_file.display()
            ))
        });
    }
    serde_json::from_str::<ReviewDecision>(fallback_stdout.trim()).map_err(|e| {
        Error::Config(format!(
            "Reviewer 未生成 review JSON 文件，且 stdout 无法解析为 ReviewDecision：{e}"
        ))
    })
}

fn render_review_report_markdown(
    mandate_id: &str,
    spec: &CodeTaskSpec,
    rounds: &[RoundRecord],
    patch: &ExtractedPatch,
    approved: bool,
) -> String {
    let mut md = format!(
        "# Multi-Role Code Review Report\n\n\
         - **Mandate**: `{mandate_id}`\n\
         - **Repository**: `{}` (`{}`)\n\
         - **Reviewer Approved**: `{approved}`\n\
         - **Changed Files**: {}\n\
         - **Patch SHA-256**: `{}` ({} bytes)\n\n\
         ## Rounds\n\n",
        spec.repo_url,
        spec.base_ref,
        if patch.changed_files.is_empty() {
            "(none)".to_string()
        } else {
            patch.changed_files.join(", ")
        },
        patch.sha256_hex,
        patch.bytes_len
    );
    for r in rounds {
        md.push_str(&format!(
            "### Round {} (`coder={}` -> `reviewer={}`)\n\
             - **Verification Passed**: `{}`\n\
             - **Verdict**: `{:?}`\n\
             - **Summary**: {}\n",
            r.round, r.coder_profile, r.reviewer_profile, r.verification_passed, r.decision.verdict, r.decision.summary
        ));
        if !r.decision.blocking_issues.is_empty() {
            md.push_str("- **Blocking Issues**:\n");
            for issue in &r.decision.blocking_issues {
                md.push_str(&format!("  - {issue}\n"));
            }
        }
        md.push('\n');
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};
    use yezelhlev::ordo::orgy::v1::RoleAssignment;
    use crate::patch_guard::hardened_git_command;

    struct FakeCollabRunner {
        approve_on_round: u32,
        coder_calls: AtomicU32,
    }

    impl RoleRunner for FakeCollabRunner {
        fn run_role(
            &self,
            handle: &SandboxHandle,
            role: &str,
            profile: &ParsedAgentProfile,
            _prompt: &str,
            _json_schema_path: Option<&Path>,
            _timeout: Duration,
        ) -> Result<String> {
            match role {
                "coder" => {
                    let round = self.coder_calls.fetch_add(1, Ordering::SeqCst) + 1;
                    assert_eq!(profile.harness, "agy");
                    assert_eq!(profile.model.as_deref(), Some("helium"));
                    let content = if round == 1 {
                        "fn answer() -> i32 { 41 }\n"
                    } else {
                        "fn answer() -> i32 { 42 }\n"
                    };
                    fs::write(handle.workspace_dir.join("lib.rs"), content)?;
                    Ok(format!("coder round {round} done"))
                }
                "reviewer" => {
                    let round = self.coder_calls.load(Ordering::SeqCst);
                    assert_eq!(profile.harness, "agy");
                    assert_eq!(profile.model.as_deref(), Some("neon"));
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
                    let json = serde_json::to_string_pretty(&decision)?;
                    fs::write(
                        handle.handoff_dir.join(format!("round-{round}-review.json")),
                        &json,
                    )?;
                    Ok(json)
                }
                other => Err(Error::Config(format!("unknown role {other}"))),
            }
        }

        fn run_verification(
            &self,
            _handle: &SandboxHandle,
            _command_line: &str,
            _timeout: Duration,
        ) -> Result<(bool, String)> {
            Ok((true, "tests ok".into()))
        }
    }

    fn create_local_source_repo(root: &Path) -> PathBuf {
        let src = root.join("origin-repo");
        fs::create_dir_all(&src).unwrap();
        assert!(hardened_git_command(Some(&src)).args(["init", "-b", "master"]).output().unwrap().status.success());
        assert!(hardened_git_command(Some(&src)).args(["config", "user.name", "tester"]).output().unwrap().status.success());
        assert!(hardened_git_command(Some(&src)).args(["config", "user.email", "t@local"]).output().unwrap().status.success());
        fs::write(src.join("lib.rs"), "fn answer() -> i32 { 0 }\n").unwrap();
        assert!(hardened_git_command(Some(&src)).args(["add", "-A"]).output().unwrap().status.success());
        assert!(hardened_git_command(Some(&src)).args(["commit", "-m", "init"]).output().unwrap().status.success());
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

        let spec = CodeTaskSpec {
            repo_url: repo.to_string_lossy().into_owned(),
            base_ref: "master".into(),
            goal_summary: "Make answer() return 42".into(),
            allow_pr_creation: true,
            role_assignments: vec![
                RoleAssignment {
                    role: "coder".into(),
                    agent_profile: "agy:helium".into(),
                    ..Default::default()
                },
                RoleAssignment {
                    role: "reviewer".into(),
                    agent_profile: "agy:neon".into(),
                    ..Default::default()
                },
            ],
            max_rounds: Some(3),
            verification_commands: vec!["echo ok".into()],
            ..Default::default()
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
            Duration::from_secs(30),
            &runner,
            |msg| events.push(msg),
        )
        .unwrap();

        assert!(outcome.approved_by_reviewer);
        assert!(!outcome.escalated_to_human);
        assert_eq!(outcome.rounds_completed, 2);
        assert_eq!(outcome.extracted_patch.changed_files, vec!["lib.rs"]);
        assert!(outcome.extracted_patch.unified_diff.contains("+fn answer() -> i32 { 42 }"));
        assert!(outcome.review_report_markdown.contains("agy:helium"));
        assert!(outcome.review_report_markdown.contains("agy:neon"));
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

        let spec = CodeTaskSpec {
            repo_url: repo.to_string_lossy().into_owned(),
            base_ref: "master".into(),
            goal_summary: "Never approved".into(),
            role_assignments: vec![
                RoleAssignment {
                    role: "coder".into(),
                    agent_profile: "agy:helium".into(),
                    ..Default::default()
                },
                RoleAssignment {
                    role: "reviewer".into(),
                    agent_profile: "agy:neon".into(),
                    ..Default::default()
                },
            ],
            max_rounds: Some(2),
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
            Duration::from_secs(30),
            &runner,
            |_| {},
        )
        .unwrap();

        assert!(!outcome.approved_by_reviewer);
        assert!(outcome.escalated_to_human);
        assert_eq!(outcome.rounds_completed, 2);
        let _ = fs::remove_dir_all(&root);
    }
}
