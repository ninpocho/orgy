//! Phase 1 出站控制面执行循环（`orgy agent`）：
//! 主动通过 HTTP/2 ConnectRPC 连接 `ordo`，绝不监听任何入站端口。

use std::collections::HashSet;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use buffa::MessageField;
use buffa_types::google::protobuf::Timestamp;
use chrono::Utc;
use connectrpc::Protocol;
use connectrpc::client::{ClientBody, ClientConfig, ClientTransport, Http2Connection};
use http::{HeaderValue, header};
use sha2::{Digest, Sha256};
use yezelhlev::common::v1::{
    ArtifactKind, ArtifactRef, BudgetUsage, ContentFingerprint, HashAlgorithm, TrustLevel,
};
use yezelhlev::connect::ordo::orgy::v1::{
    MandateLeaseServiceClient, RunnerServiceClient, SpoolServiceClient,
};
use yezelhlev::ordo::orgy::v1::{
    AcknowledgeSpoolIngestRequest, CompleteMandateLeaseRequest, DownloadSpoolBlobRequest,
    EmitMandateEventRequest, HeartbeatRequest, LeasedMandate, MandateEventKind, MandateOutcome,
    PullMandateLeaseRequest, RegisterRunnerRequest, RenewLeaseRequest, RunnerProfile, SpoolPurpose,
    SpoolUploadHeader, UploadSpoolBlobRequest, download_spool_blob_response, mandate,
    upload_spool_blob_request,
};

use crate::collab::{SandboxRoleRunner, execute_code_task_collab};
use crate::error::{Error, Result};
use crate::harness::HarnessRegistry;
use crate::publish::execute_code_publish;
use crate::sandbox::{DockerSandboxConfig, DockerSandboxDriver, WorktreeSandboxDriver};

/// 在每个出站 HTTP/2 ConnectRPC 请求中注入 Bearer Token。
#[derive(Clone)]
pub struct BearerTransport<T> {
    inner: T,
    bearer: HeaderValue,
}

impl<T> BearerTransport<T> {
    pub fn new(inner: T, token: &str) -> Result<Self> {
        let bearer = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| Error::Config(format!("无效的 Bearer token: {e}")))?;
        Ok(Self { inner, bearer })
    }
}

impl<T: ClientTransport> ClientTransport for BearerTransport<T> {
    type ResponseBody = T::ResponseBody;
    type Error = T::Error;

    fn send(
        &self,
        mut request: http::Request<ClientBody>,
    ) -> Pin<
        Box<
            dyn std::future::Future<
                    Output = std::result::Result<http::Response<Self::ResponseBody>, Self::Error>,
                > + Send
                + 'static,
        >,
    > {
        request
            .headers_mut()
            .insert(header::AUTHORIZATION, self.bearer.clone());
        self.inner.send(request)
    }
}

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub ordo_url: String,
    pub token: String,
    pub node_id: String,
    pub profile: RunnerProfile,
    pub capabilities: Vec<String>,
    pub max_concurrency: u32,
    pub lease_ttl_seconds: u32,
    pub sandbox_mode: String,
    pub docker_image: String,
    pub work_root: PathBuf,
    pub dry_run: bool,
    pub once: bool,
}

pub fn build_register_request(
    node_id: impl Into<String>,
    boot_id: impl Into<String>,
    profile: RunnerProfile,
    capabilities: Vec<String>,
    max_concurrency: u32,
) -> RegisterRunnerRequest {
    RegisterRunnerRequest {
        node_id: node_id.into(),
        boot_id: boot_id.into(),
        profile: buffa::EnumValue::Known(profile),
        capabilities,
        max_concurrency,
        version: env!("CARGO_PKG_VERSION").to_string(),
        ..Default::default()
    }
}

fn now_ts() -> Timestamp {
    let now = Utc::now();
    Timestamp {
        seconds: now.timestamp(),
        nanos: now.timestamp_subsec_nanos() as i32,
        ..Default::default()
    }
}

/// 启动 `orgy agent` 出站控制面主循环（阻塞当前线程，内部建立 Tokio Runtime）。
pub fn run_agent_blocking(cfg: AgentConfig) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::Config(format!("启动 Tokio 运行时失败: {e}")))?;
    rt.block_on(run_agent(cfg))
}

pub async fn run_agent(cfg: AgentConfig) -> Result<()> {
    let uri: http::Uri = cfg
        .ordo_url
        .parse()
        .map_err(|e| Error::Config(format!("无效的 ordo_url '{}': {e}", cfg.ordo_url)))?;

    let h2 = Http2Connection::connect_plaintext(uri.clone())
        .await
        .map_err(|e| Error::Config(format!("无法连接 ordo ({}): {e}", cfg.ordo_url)))?
        .shared(1024);

    let transport = BearerTransport::new(h2, &cfg.token)?;
    let client_cfg = ClientConfig::new(uri).with_protocol(Protocol::Connect);

    let runner_client = RunnerServiceClient::new(transport.clone(), client_cfg.clone());
    let lease_client = MandateLeaseServiceClient::new(transport.clone(), client_cfg.clone());
    let spool_client = SpoolServiceClient::new(transport, client_cfg);

    let boot_id = uuid::Uuid::new_v4().to_string();
    let reg_resp = runner_client
        .register_runner(build_register_request(
            cfg.node_id.clone(),
            boot_id.clone(),
            cfg.profile,
            cfg.capabilities.clone(),
            cfg.max_concurrency,
        ))
        .await
        .map_err(|e| Error::Config(format!("RegisterRunner 失败: {e}")))?
        .into_owned();

    println!(
        "[orgy] 已注册到 ordo: node_id={}, boot_id={}, heartbeat={}s, reclaimed={:?}",
        reg_resp.node_id,
        reg_resp.boot_id,
        reg_resp.heartbeat_interval_seconds,
        reg_resp.reclaimed_lease_ids
    );

    let active_leases = Arc::new(Mutex::new(HashSet::<String>::new()));
    let cancelled_leases = Arc::new(Mutex::new(HashSet::<String>::new()));

    // 后台周期心跳协程
    let hb_interval = Duration::from_secs(reg_resp.heartbeat_interval_seconds.max(5) as u64);
    let hb_runner = runner_client.clone();
    let hb_node_id = cfg.node_id.clone();
    let hb_boot_id = boot_id.clone();
    let hb_max_conc = cfg.max_concurrency;
    let hb_active = Arc::clone(&active_leases);
    let hb_cancelled = Arc::clone(&cancelled_leases);
    let hb_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(hb_interval);
        loop {
            ticker.tick().await;
            let active: Vec<String> = hb_active
                .lock()
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            let available_slots = hb_max_conc.saturating_sub(active.len() as u32);
            match hb_runner
                .heartbeat(HeartbeatRequest {
                    node_id: hb_node_id.clone(),
                    boot_id: hb_boot_id.clone(),
                    active_lease_ids: active,
                    available_slots,
                    observed_at: MessageField::some(now_ts()),
                    ..Default::default()
                })
                .await
            {
                Ok(resp) => {
                    let owned = resp.into_owned();
                    if !owned.cancel_lease_ids.is_empty()
                        && let Ok(mut c) = hb_cancelled.lock()
                    {
                        for id in owned.cancel_lease_ids {
                            c.insert(id);
                        }
                    }
                }
                Err(err) => eprintln!("[orgy] 心跳上报失败: {err}"),
            }
        }
    });

    // 出站拉单主循环
    loop {
        let active_count = active_leases.lock().map(|s| s.len() as u32).unwrap_or(0);
        let free_slots = cfg.max_concurrency.saturating_sub(active_count);

        let mut backoff = Duration::from_secs(5);
        if free_slots > 0 {
            match lease_client
                .pull_mandate_lease(PullMandateLeaseRequest {
                    node_id: cfg.node_id.clone(),
                    boot_id: boot_id.clone(),
                    capabilities: cfg.capabilities.clone(),
                    max_items: free_slots.min(10),
                    requested_ttl_seconds: cfg.lease_ttl_seconds.clamp(15, 3600),
                    ..Default::default()
                })
                .await
            {
                Ok(resp) => {
                    let owned = resp.into_owned();
                    backoff = Duration::from_secs(owned.poll_backoff_seconds.max(1) as u64);
                    for lease in owned.leases {
                        execute_leased_mandate(
                            &cfg,
                            &boot_id,
                            lease,
                            &lease_client,
                            &spool_client,
                            &active_leases,
                            &cancelled_leases,
                        )
                        .await?;
                    }
                }
                Err(err) => {
                    eprintln!("[orgy] PullMandateLease 失败: {err}");
                }
            }
        }

        if cfg.once {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = tokio::signal::ctrl_c() => {
                println!("[orgy] 收到中断信号，优雅退出...");
                break;
            }
        }
    }

    hb_handle.abort();
    Ok(())
}

/// 执行单个租约（支持 `CodeTaskSpec` 真实角色协作 / `--dry-run` 干跑，以及 `CodePublishSpec` 无状态安全推分支）。
async fn execute_leased_mandate<T>(
    cfg: &AgentConfig,
    boot_id: &str,
    leased: LeasedMandate,
    lease_client: &MandateLeaseServiceClient<T>,
    spool_client: &SpoolServiceClient<T>,
    active_leases: &Arc<Mutex<HashSet<String>>>,
    cancelled_leases: &Arc<Mutex<HashSet<String>>>,
) -> Result<()>
where
    T: ClientTransport,
    T::ResponseBody: Unpin,
    <T::ResponseBody as connectrpc::http_body::Body>::Error:
        Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let node_id = cfg.node_id.as_str();
    let started = Instant::now();
    let lease_id = leased.lease_id.clone();
    let mandate = leased
        .mandate
        .as_option()
        .ok_or_else(|| Error::Config("LeasedMandate 缺少 mandate 载荷".into()))?;
    let mandate_id = mandate.mandate_id.clone();

    if let Ok(mut set) = active_leases.lock() {
        set.insert(lease_id.clone());
    }

    println!("[orgy] 领单成功: mandate_id={mandate_id}, lease_id={lease_id}");

    let _ = lease_client
        .emit_mandate_event(EmitMandateEventRequest {
            lease_id: lease_id.clone(),
            node_id: node_id.to_string(),
            boot_id: boot_id.to_string(),
            event_id: uuid::Uuid::new_v4().to_string(),
            kind: buffa::EnumValue::Known(MandateEventKind::Progress),
            message: format!("Runner {node_id} accepted lease and started execution"),
            emitted_at: MessageField::some(now_ts()),
            ..Default::default()
        })
        .await;

    let mut should_abort = cancelled_leases
        .lock()
        .map(|s| s.contains(&lease_id))
        .unwrap_or(false);
    if !should_abort
        && let Ok(renew) = lease_client
            .renew_lease(RenewLeaseRequest {
                lease_id: lease_id.clone(),
                node_id: node_id.to_string(),
                boot_id: boot_id.to_string(),
                extend_seconds: 120,
                ..Default::default()
            })
            .await
    {
        should_abort = renew.view().should_abort;
    }

    let (outcome, summary, output_artifacts) = if should_abort {
        (
            MandateOutcome::AbortedCancelled,
            Some("Lease aborted on control-plane signal".to_string()),
            Vec::new(),
        )
    } else {
        match &mandate.spec {
            Some(mandate::Spec::CodeTask(spec)) if cfg.dry_run => {
                let stub_patch = format!(
                    "diff --git a/ORGY_DRY_RUN.md b/ORGY_DRY_RUN.md\n\
                     new file mode 100644\n\
                     --- /dev/null\n\
                     +++ b/ORGY_DRY_RUN.md\n\
                     @@ -0,0 +1,2 @@\n\
                     +# Dry-run patch for {}\n\
                     +Goal: {}\n",
                    spec.repo_url, spec.goal_summary
                )
                .into_bytes();
                let uploaded = upload_mandate_artifact_blob(
                    spool_client,
                    node_id,
                    boot_id,
                    &mandate_id,
                    &format!("patch-{mandate_id}-{lease_id}"),
                    ArtifactKind::GitPatch,
                    "Unified Git Patch (dry-run)",
                    "text/x-diff",
                    stub_patch,
                )
                .await?;
                (
                    MandateOutcome::Succeeded,
                    Some(format!("Dry-run uploaded patch artifact {}", uploaded.uri)),
                    vec![uploaded],
                )
            }
            Some(mandate::Spec::CodeTask(spec)) => {
                let spec_owned = (**spec).clone();
                let mandate_id_c = mandate_id.clone();
                let work_root = cfg.work_root.clone();
                let sandbox_mode = cfg.sandbox_mode.clone();
                let docker_image = cfg.docker_image.clone();
                let per_turn_timeout = Duration::from_secs(
                    mandate
                        .budget_cap
                        .as_option()
                        .map(|b| b.max_wall_seconds as u64)
                        .unwrap_or(300)
                        .clamp(30, 1800),
                );
                let progress_msgs = Arc::new(Mutex::new(Vec::<String>::new()));
                let progress_sink = Arc::clone(&progress_msgs);

                let collab_res = tokio::task::spawn_blocking(move || {
                    let harnesses = HarnessRegistry::from_env();
                    let sandbox_root = work_root.join("sandboxes");
                    let log_root = work_root.join("logs");
                    if sandbox_mode.eq_ignore_ascii_case("docker") {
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
                            &mandate_id_c,
                            &spec_owned,
                            &sandbox_root,
                            per_turn_timeout,
                            &runner,
                            |msg| {
                                if let Ok(mut v) = progress_sink.lock() {
                                    v.push(msg);
                                }
                            },
                        )
                    } else {
                        let driver = WorktreeSandboxDriver::new(log_root);
                        let runner = SandboxRoleRunner {
                            driver: &driver,
                            harnesses: &harnesses,
                            inside_container: false,
                        };
                        execute_code_task_collab(
                            &mandate_id_c,
                            &spec_owned,
                            &sandbox_root,
                            per_turn_timeout,
                            &runner,
                            |msg| {
                                if let Ok(mut v) = progress_sink.lock() {
                                    v.push(msg);
                                }
                            },
                        )
                    }
                })
                .await
                .map_err(|e| Error::Other(format!("collab worker join error: {e}")))?;

                // 上报执行过程中收集的里程碑进度
                if let Ok(msgs) = progress_msgs.lock() {
                    for msg in msgs.iter() {
                        let _ = lease_client
                            .emit_mandate_event(EmitMandateEventRequest {
                                lease_id: lease_id.clone(),
                                node_id: node_id.to_string(),
                                boot_id: boot_id.to_string(),
                                event_id: uuid::Uuid::new_v4().to_string(),
                                kind: buffa::EnumValue::Known(MandateEventKind::Progress),
                                message: msg.clone(),
                                emitted_at: MessageField::some(now_ts()),
                                ..Default::default()
                            })
                            .await;
                    }
                }

                match collab_res {
                    Ok(collab) => {
                        let mut artifacts = Vec::new();
                        if !collab.extracted_patch.unified_diff.is_empty() {
                            let patch_ref = upload_mandate_artifact_blob(
                                spool_client,
                                node_id,
                                boot_id,
                                &mandate_id,
                                &format!("patch-{mandate_id}-{lease_id}"),
                                ArtifactKind::GitPatch,
                                "Unified Git Patch",
                                "text/x-diff",
                                collab.extracted_patch.unified_diff.into_bytes(),
                            )
                            .await?;
                            artifacts.push(patch_ref);
                        }
                        let report_ref = upload_mandate_artifact_blob(
                            spool_client,
                            node_id,
                            boot_id,
                            &mandate_id,
                            &format!("report-{mandate_id}-{lease_id}"),
                            ArtifactKind::ReportMarkdown,
                            "Multi-Role Review Report",
                            "text/markdown",
                            collab.review_report_markdown.into_bytes(),
                        )
                        .await?;
                        artifacts.push(report_ref);

                        (
                            MandateOutcome::Succeeded,
                            Some(format!(
                                "Completed {} round(s); reviewer_approved={}, changed_files={}",
                                collab.rounds_completed,
                                collab.approved_by_reviewer,
                                collab.extracted_patch.changed_files.join(", ")
                            )),
                            artifacts,
                        )
                    }
                    Err(err) => (
                        MandateOutcome::Failed,
                        Some(format!("CodeTask execution failed: {err}")),
                        Vec::new(),
                    ),
                }
            }
            Some(mandate::Spec::CodePublish(spec)) => {
                // 1. 通过 SpoolService.DownloadSpoolBlob 流式拉取已审批 Patch
                let mut dl = spool_client
                    .download_spool_blob(DownloadSpoolBlobRequest {
                        spool_id: spec.patch_spool_id.clone(),
                        offset_bytes: 0,
                        ..Default::default()
                    })
                    .await
                    .map_err(|e| Error::Config(format!("DownloadSpoolBlob 失败: {e}")))?;
                let mut patch_bytes = Vec::new();
                while let Some(frame) = dl
                    .message()
                    .await
                    .map_err(|e| Error::Config(format!("读取 Patch 分片失败: {e}")))?
                {
                    if let Some(download_spool_blob_response::Payload::Chunk(chunk)) =
                        frame.to_owned_message().payload
                    {
                        patch_bytes.extend_from_slice(&chunk);
                    }
                }

                // 2. 在全新干净目录校验 SHA-256、git apply 并推送目标分支
                let spec_owned = (**spec).clone();
                let staging_root = cfg.work_root.join("publish");
                let pub_res = tokio::task::spawn_blocking(move || {
                    execute_code_publish(&spec_owned, &patch_bytes, &staging_root)
                })
                .await
                .map_err(|e| Error::Other(format!("publish worker join error: {e}")))?;

                match pub_res {
                    Ok(published) => {
                        let pr_ref = ArtifactRef {
                            artifact_id: uuid::Uuid::new_v4().to_string(),
                            kind: buffa::EnumValue::Known(ArtifactKind::GithubPr),
                            uri: published.pushed_uri.clone(),
                            title: Some(format!("Published branch {}", published.target_branch)),
                            trust_level: buffa::EnumValue::Known(TrustLevel::Verified),
                            created_at: MessageField::some(now_ts()),
                            ..Default::default()
                        };
                        // 通知 ordo 释放已消费的 Patch Spool Blob
                        let _ = spool_client
                            .acknowledge_spool_ingest(AcknowledgeSpoolIngestRequest {
                                spool_id: spec.patch_spool_id.clone(),
                                node_id: node_id.to_string(),
                                boot_id: boot_id.to_string(),
                                ingested_doc_ref: MessageField::some(pr_ref.clone()),
                                acknowledged_at: MessageField::some(now_ts()),
                                ..Default::default()
                            })
                            .await;
                        (
                            MandateOutcome::Succeeded,
                            Some(format!(
                                "Published branch {} (commit {})",
                                published.target_branch, published.commit_sha
                            )),
                            vec![pr_ref],
                        )
                    }
                    Err(err) => (
                        MandateOutcome::Failed,
                        Some(format!("CodePublish rejected or failed: {err}")),
                        Vec::new(),
                    ),
                }
            }
            _ => (
                MandateOutcome::Succeeded,
                Some("Mandate settled".into()),
                Vec::new(),
            ),
        }
    };

    let _ = lease_client
        .complete_mandate_lease(CompleteMandateLeaseRequest {
            lease_id: lease_id.clone(),
            node_id: node_id.to_string(),
            boot_id: boot_id.to_string(),
            outcome: buffa::EnumValue::Known(outcome),
            summary,
            output_artifacts,
            usage: MessageField::some(BudgetUsage {
                wall_ms: started.elapsed().as_millis() as u64,
                ..Default::default()
            }),
            completed_at: MessageField::some(now_ts()),
            ..Default::default()
        })
        .await
        .map_err(|e| Error::Config(format!("CompleteMandateLease 失败: {e}")))?;

    if let Ok(mut set) = active_leases.lock() {
        set.remove(&lease_id);
    }
    println!("[orgy] 结算完成: mandate_id={mandate_id}, lease_id={lease_id}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn upload_mandate_artifact_blob<T>(
    spool_client: &SpoolServiceClient<T>,
    node_id: &str,
    boot_id: &str,
    mandate_id: &str,
    idempotency_key: &str,
    kind: ArtifactKind,
    title: &str,
    mime_type: &str,
    bytes: Vec<u8>,
) -> Result<ArtifactRef>
where
    T: ClientTransport,
    T::ResponseBody: Unpin,
    <T::ResponseBody as connectrpc::http_body::Body>::Error:
        Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let sha256_hex = hex::encode(Sha256::digest(&bytes));
    let mut artifact_ref = ArtifactRef {
        artifact_id: uuid::Uuid::new_v4().to_string(),
        kind: buffa::EnumValue::Known(kind),
        uri: format!("spool://mandate/{mandate_id}"),
        title: Some(title.to_string()),
        mime_type: Some(mime_type.to_string()),
        size_bytes: Some(bytes.len() as u64),
        fingerprint: MessageField::some(ContentFingerprint {
            algorithm: buffa::EnumValue::Known(HashAlgorithm::Sha256),
            value: sha256_hex.clone(),
            ..Default::default()
        }),
        trust_level: buffa::EnumValue::Known(TrustLevel::Verified),
        created_at: MessageField::some(now_ts()),
        ..Default::default()
    };

    let mut frames = vec![UploadSpoolBlobRequest {
        payload: Some(upload_spool_blob_request::Payload::Header(Box::new(
            SpoolUploadHeader {
                node_id: node_id.to_string(),
                boot_id: boot_id.to_string(),
                idempotency_key: idempotency_key.to_string(),
                artifact: MessageField::some(artifact_ref.clone()),
                dedup_fingerprint: MessageField::some(ContentFingerprint {
                    algorithm: buffa::EnumValue::Known(HashAlgorithm::Sha256),
                    value: sha256_hex,
                    ..Default::default()
                }),
                captured_at: MessageField::some(now_ts()),
                purpose: buffa::EnumValue::Known(SpoolPurpose::MandateArtifact),
                source_mandate_id: Some(mandate_id.to_string()),
                ..Default::default()
            },
        ))),
        ..Default::default()
    }];

    for chunk in bytes.chunks(64 * 1024) {
        frames.push(UploadSpoolBlobRequest {
            payload: Some(upload_spool_blob_request::Payload::Chunk(chunk.to_vec())),
            ..Default::default()
        });
    }

    let upload = spool_client
        .upload_spool_blob(futures::stream::iter(frames))
        .await
        .map_err(|e| Error::Config(format!("UploadSpoolBlob 失败: {e}")))?
        .into_owned();

    artifact_ref.uri = format!("spool://blob/{}", upload.spool_id);
    Ok(artifact_ref)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 构造注册请求携带能力标签与版本() {
        let req = build_register_request(
            "local-win-01",
            "00000000-0000-4000-8000-000000000001",
            RunnerProfile::Full,
            vec!["sandbox.worktree".into(), "harness.dsh".into()],
            2,
        );
        assert_eq!(req.node_id, "local-win-01");
        assert_eq!(req.max_concurrency, 2);
        assert_eq!(req.capabilities.len(), 2);
        assert_eq!(req.version, env!("CARGO_PKG_VERSION"));
    }
}
