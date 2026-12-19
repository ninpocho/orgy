//! Phase 1 出站控制面执行循环（`orgy agent`）：
//! 主动通过 HTTP/2 ConnectRPC 连接 `ordo`，绝不监听任何入站端口。

use std::collections::HashSet;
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
    CompleteMandateLeaseRequest, EmitMandateEventRequest, HeartbeatRequest, LeasedMandate,
    MandateEventKind, MandateOutcome, PullMandateLeaseRequest, RegisterRunnerRequest,
    RenewLeaseRequest, RunnerProfile, SpoolPurpose, SpoolUploadHeader, UploadSpoolBlobRequest,
    mandate, upload_spool_blob_request,
};

use crate::error::{Error, Result};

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
                            &cfg.node_id,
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

/// M1.1 租约执行闭环（Dry-Run 脚手架：续租 → 上报事件 → 上传 Spool 产物 → 结算）。
/// M1.2 将把此处替换为 `RoleCollabEngine`（Docker/Worktree 沙箱 + `dsh`/`agy` 角色接力）。
async fn execute_leased_mandate<T>(
    node_id: &str,
    boot_id: &str,
    leased: LeasedMandate,
    lease_client: &MandateLeaseServiceClient<T>,
    spool_client: &SpoolServiceClient<T>,
    active_leases: &Arc<Mutex<HashSet<String>>>,
    cancelled_leases: &Arc<Mutex<HashSet<String>>>,
) -> Result<()>
where
    T: ClientTransport,
    <T::ResponseBody as connectrpc::http_body::Body>::Error:
        Into<Box<dyn std::error::Error + Send + Sync>>,
{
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
            message: format!("Runner {node_id} accepted lease and started sandbox preparation"),
            emitted_at: MessageField::some(now_ts()),
            ..Default::default()
        })
        .await;

    // 续租探活并检查是否被 ordo 取消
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
                extend_seconds: 60,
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
            Some(mandate::Spec::CodeTask(spec)) => {
                // M1.1 联调占位：上传一份标准 unified diff 至 ordo Spool 供 giftia 读取审批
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
                let patch_sha = hex::encode(Sha256::digest(&stub_patch));
                let artifact_id = uuid::Uuid::new_v4().to_string();
                let artifact_ref = ArtifactRef {
                    artifact_id,
                    kind: buffa::EnumValue::Known(ArtifactKind::GitPatch),
                    uri: format!("spool://mandate/{mandate_id}/patch.diff"),
                    title: Some("Unified Git Patch (M1.1 dry-run)".into()),
                    mime_type: Some("text/x-diff".into()),
                    size_bytes: Some(stub_patch.len() as u64),
                    fingerprint: MessageField::some(ContentFingerprint {
                        algorithm: buffa::EnumValue::Known(HashAlgorithm::Sha256),
                        value: patch_sha.clone(),
                        ..Default::default()
                    }),
                    trust_level: buffa::EnumValue::Known(TrustLevel::Verified),
                    created_at: MessageField::some(now_ts()),
                    ..Default::default()
                };

                let frames = vec![
                    UploadSpoolBlobRequest {
                        payload: Some(upload_spool_blob_request::Payload::Header(Box::new(
                            SpoolUploadHeader {
                                node_id: node_id.to_string(),
                                boot_id: boot_id.to_string(),
                                idempotency_key: format!("patch-{mandate_id}-{lease_id}"),
                                artifact: MessageField::some(artifact_ref.clone()),
                                dedup_fingerprint: MessageField::some(ContentFingerprint {
                                    algorithm: buffa::EnumValue::Known(HashAlgorithm::Sha256),
                                    value: patch_sha,
                                    ..Default::default()
                                }),
                                captured_at: MessageField::some(now_ts()),
                                purpose: buffa::EnumValue::Known(SpoolPurpose::MandateArtifact),
                                source_mandate_id: Some(mandate_id.clone()),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                    UploadSpoolBlobRequest {
                        payload: Some(upload_spool_blob_request::Payload::Chunk(stub_patch)),
                        ..Default::default()
                    },
                ];

                let upload = spool_client
                    .upload_spool_blob(futures::stream::iter(frames))
                    .await
                    .map_err(|e| Error::Config(format!("UploadSpoolBlob 失败: {e}")))?
                    .into_owned();

                let mut final_ref = artifact_ref;
                final_ref.uri = format!("spool://blob/{}", upload.spool_id);

                (
                    MandateOutcome::Succeeded,
                    Some(format!(
                        "M1.1 dry-run uploaded patch spool_id={} ({} bytes)",
                        upload.spool_id, upload.stored_bytes
                    )),
                    vec![final_ref],
                )
            }
            _ => (
                MandateOutcome::Succeeded,
                Some("M1.1 dry-run mandate settled".into()),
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
