//! 出站控制面执行循环（`orgy agent`）：
//! 主动通过 HTTP/2 ConnectRPC 连接 `ordo`，绝不监听任何入站端口。
//!
//! 本模块是 `orgy` 内部唯一依赖 `yezelhlev` Protobuf 契约的边界适配层，负责将外部契约类型
//! 映射为内部领域结构（`CollabSpec`、`PublishSpec`、`QuotaReading`）。
//!
//! 关键工程保证：
//! - **真并发执行 + 零槽位泄漏**：按 `max_concurrency` 在 `JoinSet` 中并发运行多条租约，
//!   通过 RAII 守卫保证任何提前返回/异常都能释放槽位并中止后台续租协程；
//! - **后台自动续租与秒级取消**：每条租约独立起后台 `RenewLease` 协程（每 `ttl/3` 续租一次），
//!   收到 `should_abort` 或心跳取消信号立即置位 `cancel_flag` 强杀进程树/容器；
//! - **真实时事件流**：执行进度通过 `mpsc` 通道实时异步调用 `EmitMandateEvent`；
//! - **订阅额度遥测**：使用 `agy` 执行时结算同步采集 `agy usage --json` 上报 OCO 预算；
//! - **Push-only 发布语义**：`CodePublishSpec` 默认仅推送目标分支，不自动开 PR。

use std::collections::HashSet;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use buffa::MessageField;
use buffa_types::google::protobuf::Timestamp;
use chrono::Utc;
use connectrpc::Protocol;
use connectrpc::client::{ClientBody, ClientConfig, ClientTransport, Http2Connection};
use http::{HeaderValue, header};
use sha2::{Digest, Sha256};
use tokio::task::{JoinHandle, JoinSet};
use yezelhlev::common::v1::{
    ArtifactKind, ArtifactRef, BudgetUsage, ContentFingerprint, HashAlgorithm, QuotaUsage,
    TrustLevel,
};
use yezelhlev::connect::ordo::orgy::v1::{
    MandateLeaseServiceClient, RunnerServiceClient, SpoolServiceClient,
};
use yezelhlev::ordo::orgy::v1::{
    AcknowledgeSpoolIngestRequest, CodePublishSpec, CodeTaskSpec, CompleteMandateLeaseRequest,
    DownloadSpoolBlobRequest, EmitMandateEventRequest, HeartbeatRequest, LeasedMandate,
    MandateEventKind, MandateOutcome, PullMandateLeaseRequest, RegisterRunnerRequest,
    RenewLeaseRequest, RunnerProfile, SpoolPurpose, SpoolUploadHeader, UploadSpoolBlobRequest,
    download_spool_blob_response, mandate, upload_spool_blob_request,
};

use crate::collab::{
    CollabSpec, CollabTimeouts, RoleAssignmentSpec, SandboxRoleRunner, execute_code_task_collab,
};
use crate::error::{Error, Result};
use crate::harness::HarnessRegistry;
use crate::publish::{PublishSpec, execute_code_publish};
use crate::runtime::QuotaReading;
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
    pub capabilities: Vec<String>,
    pub max_concurrency: u32,
    pub lease_ttl_seconds: u32,
    pub per_turn_timeout_secs: u64,
    pub sandbox_mode: String,
    pub docker_image: String,
    pub docker_cache_mounts: Vec<(PathBuf, String)>,
    pub verify_allow_network: bool,
    pub allow_binary_patch: bool,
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

fn code_task_to_collab_spec(spec: &CodeTaskSpec, cfg: &AgentConfig) -> CollabSpec {
    CollabSpec {
        repo_url: spec.repo_url.clone(),
        base_ref: spec.base_ref.clone(),
        goal_summary: spec.goal_summary.clone(),
        role_assignments: spec
            .role_assignments
            .iter()
            .map(|r| RoleAssignmentSpec {
                role: r.role.clone(),
                agent_profile: r.agent_profile.clone(),
            })
            .collect(),
        max_rounds: spec.max_rounds.unwrap_or(3),
        verification_commands: spec.verification_commands.clone(),
        allow_binary_patch: cfg.allow_binary_patch,
        verify_allow_network: cfg.verify_allow_network,
    }
}

fn code_publish_to_publish_spec(spec: &CodePublishSpec, cfg: &AgentConfig) -> Result<PublishSpec> {
    let expected_fp = spec
        .expected_patch_fingerprint
        .as_option()
        .ok_or_else(|| Error::Config("CodePublishSpec 缺少 expected_patch_fingerprint".into()))?;
    Ok(PublishSpec {
        repo_url: spec.repo_url.clone(),
        base_ref: spec.base_ref.clone(),
        target_branch: spec.target_branch.clone(),
        expected_patch_sha256: expected_fp.value.clone(),
        commit_title: spec.pr_title.clone(),
        commit_body: spec.pr_body.clone(),
        allow_binary_patch: cfg.allow_binary_patch,
    })
}

fn quota_reading_to_proto(q: QuotaReading) -> QuotaUsage {
    QuotaUsage {
        provider: q.provider,
        unit: q.unit,
        consumed: q.consumed,
        remaining_percent: q.remaining_percent,
        window_label: q.window_label,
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

/// RAII 租约槽位守卫：无论执行成功、失败或 `?` 提前退出，确保释放并发槽位与取消集合。
struct LeaseActiveGuard {
    lease_id: String,
    active_leases: Arc<Mutex<HashSet<String>>>,
    cancelled_leases: Arc<Mutex<HashSet<String>>>,
}

impl Drop for LeaseActiveGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.active_leases.lock() {
            set.remove(&self.lease_id);
        }
        if let Ok(mut set) = self.cancelled_leases.lock() {
            set.remove(&self.lease_id);
        }
    }
}

/// RAII 续租协程守卫：确保后台 `RenewLease` 协程在任何退出路径都会被立即中止。
struct RenewTaskGuard {
    done: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

impl Drop for RenewTaskGuard {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        self.handle.abort();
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

    // 注：TLS 与断线自动重连按阶段评审暂缓，当前保持明文 HTTP/2（h2c）。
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
            RunnerProfile::Full,
            cfg.capabilities.clone(),
            cfg.max_concurrency,
        ))
        .await
        .map_err(|e| Error::Config(format!("RegisterRunner 失败: {e}")))?
        .into_owned();

    println!(
        "[orgy] 已注册到 ordo: node_id={}, boot_id={}, caps={:?}, heartbeat={}s, reclaimed={:?}",
        reg_resp.node_id,
        reg_resp.boot_id,
        cfg.capabilities,
        reg_resp.heartbeat_interval_seconds,
        reg_resp.reclaimed_lease_ids
    );
    if !cfg.capabilities.iter().any(|c| c == "git.publish") {
        println!(
            "[orgy] 提示：当前未启用 git.publish 能力（如需承担审批后分支推送，请在 --capabilities 追加 git.publish）。"
        );
    }

    let active_leases = Arc::new(Mutex::new(HashSet::<String>::new()));
    let cancelled_leases = Arc::new(Mutex::new(HashSet::<String>::new()));
    let cfg = Arc::new(cfg);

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

    // 出站并发拉单主循环（JoinSet 真正兑现 max_concurrency）
    let mut workers: JoinSet<Result<()>> = JoinSet::new();
    loop {
        while let Some(finished) = workers.try_join_next() {
            if let Ok(Err(err)) = finished {
                eprintln!("[orgy] 任务协程异常: {err}");
            }
        }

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
                        if let Ok(mut set) = active_leases.lock() {
                            set.insert(lease.lease_id.clone());
                        }
                        let w_cfg = Arc::clone(&cfg);
                        let w_boot = boot_id.clone();
                        let w_lease_cli = lease_client.clone();
                        let w_spool_cli = spool_client.clone();
                        let w_active = Arc::clone(&active_leases);
                        let w_cancelled = Arc::clone(&cancelled_leases);
                        workers.spawn(async move {
                            execute_leased_mandate(
                                &w_cfg,
                                &w_boot,
                                lease,
                                &w_lease_cli,
                                &w_spool_cli,
                                &w_active,
                                &w_cancelled,
                            )
                            .await
                        });
                    }
                }
                Err(err) => {
                    eprintln!("[orgy] PullMandateLease 失败: {err}");
                }
            }
        }

        if cfg.once {
            while let Some(res) = workers.join_next().await {
                if let Ok(Err(err)) = res {
                    eprintln!("[orgy] 任务执行失败: {err}");
                }
            }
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

/// 并发执行单个租约：
/// - RAII 守卫确保任何提前返回都释放并发槽位并中止后台续租；
/// - 独立后台 `RenewLease` 协程周期续租（每 `ttl/3`），收到中止信号立刻拉起 `cancel_flag`；
/// - 独立 `mpsc` 实时事件转发协程，每条进度立刻调 `EmitMandateEvent` 供前端 SSE 直播；
/// - 结算时上报实际 `wall_ms` 与（若使用 `agy`）订阅额度遥测。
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
    T: ClientTransport + Clone + Send + Sync + 'static,
    T::ResponseBody: Unpin + Send + 'static,
    <T::ResponseBody as connectrpc::http_body::Body>::Error:
        Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let lease_id = leased.lease_id.clone();
    let _lease_guard = LeaseActiveGuard {
        lease_id: lease_id.clone(),
        active_leases: Arc::clone(active_leases),
        cancelled_leases: Arc::clone(cancelled_leases),
    };

    let node_id = cfg.node_id.as_str();
    let started = Instant::now();
    let mandate = leased
        .mandate
        .as_option()
        .ok_or_else(|| Error::Config("LeasedMandate 缺少 mandate 载荷".into()))?;
    let mandate_id = mandate.mandate_id.clone();

    println!("[orgy] 领单成功: mandate_id={mandate_id}, lease_id={lease_id}");

    // 1. 后台周期续租 & 取消监控协程（由 RAII 守卫托底回收）
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let renew_done = Arc::new(AtomicBool::new(false));
    let renew_handle = {
        let r_cli = lease_client.clone();
        let r_lease_id = lease_id.clone();
        let r_node_id = node_id.to_string();
        let r_boot_id = boot_id.to_string();
        let r_cancelled_set = Arc::clone(cancelled_leases);
        let r_cancel_flag = Arc::clone(&cancel_flag);
        let r_done = Arc::clone(&renew_done);
        let ttl = cfg.lease_ttl_seconds.clamp(15, 3600);
        let renew_every = Duration::from_secs((ttl / 3).max(5) as u64);
        tokio::spawn(async move {
            let mut renew_tick = tokio::time::interval(renew_every);
            renew_tick.tick().await;
            let mut cancel_poll = tokio::time::interval(Duration::from_millis(500));
            while !r_done.load(Ordering::Relaxed) {
                tokio::select! {
                    _ = cancel_poll.tick() => {
                        if r_cancelled_set
                            .lock()
                            .map(|s| s.contains(&r_lease_id))
                            .unwrap_or(false)
                        {
                            r_cancel_flag.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                    _ = renew_tick.tick() => {
                        if let Ok(resp) = r_cli
                            .renew_lease(RenewLeaseRequest {
                                lease_id: r_lease_id.clone(),
                                node_id: r_node_id.clone(),
                                boot_id: r_boot_id.clone(),
                                extend_seconds: ttl,
                                ..Default::default()
                            })
                            .await
                            && resp.view().should_abort
                        {
                            r_cancel_flag.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                }
            }
        })
    };
    let renew_guard = RenewTaskGuard {
        done: Arc::clone(&renew_done),
        handle: renew_handle,
    };

    // 2. 实时事件转发通道（on_progress -> mpsc -> EmitMandateEvent）
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let ev_forwarder = {
        let e_cli = lease_client.clone();
        let e_lease_id = lease_id.clone();
        let e_node_id = node_id.to_string();
        let e_boot_id = boot_id.to_string();
        tokio::spawn(async move {
            while let Some(msg) = ev_rx.recv().await {
                let _ = e_cli
                    .emit_mandate_event(EmitMandateEventRequest {
                        lease_id: e_lease_id.clone(),
                        node_id: e_node_id.clone(),
                        boot_id: e_boot_id.clone(),
                        event_id: uuid::Uuid::new_v4().to_string(),
                        kind: buffa::EnumValue::Known(MandateEventKind::Progress),
                        message: msg,
                        emitted_at: MessageField::some(now_ts()),
                        ..Default::default()
                    })
                    .await;
            }
        })
    };

    let _ = ev_tx.send(format!(
        "Runner {node_id} accepted lease and started execution"
    ));

    let mut quota_usages: Vec<QuotaUsage> = Vec::new();

    let (outcome, summary, output_artifacts) = if cancel_flag.load(Ordering::Relaxed) {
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
                let collab_spec = code_task_to_collab_spec(spec, cfg);
                let uses_agy = collab_spec
                    .role_assignments
                    .iter()
                    .any(|r| r.agent_profile.to_ascii_lowercase().starts_with("agy"));
                let mandate_id_c = mandate_id.clone();
                let work_root = cfg.work_root.clone();
                let sandbox_mode = cfg.sandbox_mode.clone();
                let docker_image = cfg.docker_image.clone();
                let docker_cache_mounts = cfg.docker_cache_mounts.clone();

                // 区分整单总预算（max_wall_seconds）与单轮超时上限
                let total_timeout = Duration::from_secs(
                    mandate
                        .budget_cap
                        .as_option()
                        .map(|b| b.max_wall_seconds as u64)
                        .unwrap_or(900)
                        .clamp(60, 7200),
                );
                let per_turn_timeout =
                    Duration::from_secs(cfg.per_turn_timeout_secs.clamp(30, 1800))
                        .min(total_timeout);
                let timeouts = CollabTimeouts::new(per_turn_timeout, total_timeout);

                let live_ev_tx = ev_tx.clone();
                let worker_cancel = Arc::clone(&cancel_flag);

                let (collab_res, collected_quotas) = tokio::task::spawn_blocking(move || {
                    let harnesses = HarnessRegistry::from_env();
                    let sandbox_root = work_root.join("sandboxes");
                    let log_root = work_root.join("logs");
                    let res = if sandbox_mode.eq_ignore_ascii_case("docker") {
                        let driver = DockerSandboxDriver::new(DockerSandboxConfig {
                            image: docker_image,
                            cache_mounts: docker_cache_mounts,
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
                            &collab_spec,
                            &sandbox_root,
                            timeouts,
                            &runner,
                            Some(worker_cancel),
                            |msg| {
                                let _ = live_ev_tx.send(msg);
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
                            &collab_spec,
                            &sandbox_root,
                            timeouts,
                            &runner,
                            Some(worker_cancel),
                            |msg| {
                                let _ = live_ev_tx.send(msg);
                            },
                        )
                    };
                    let quotas = if uses_agy {
                        harnesses
                            .query_quota("agy")
                            .into_iter()
                            .map(quota_reading_to_proto)
                            .collect()
                    } else {
                        Vec::new()
                    };
                    (res, quotas)
                })
                .await
                .map_err(|e| Error::Other(format!("collab worker join error: {e}")))?;

                quota_usages = collected_quotas;

                if cancel_flag.load(Ordering::Relaxed) {
                    (
                        MandateOutcome::AbortedCancelled,
                        Some("CodeTask aborted on control-plane cancellation".into()),
                        Vec::new(),
                    )
                } else {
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

                            // 注：ESCALATE_HUMAN 场景目前仍以 Succeeded 结算并交付 Patch + 评审报告给人工审阅
                            // （与 ordo 契约状态语义的进一步细化待后续确认）。
                            (
                                MandateOutcome::Succeeded,
                                Some(format!(
                                    "Completed {} round(s); reviewer_approved={}, escalated={}, changed_files={}",
                                    collab.rounds_completed,
                                    collab.approved_by_reviewer,
                                    collab.escalated_to_human,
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
            }
            Some(mandate::Spec::CodePublish(spec)) => {
                let publish_spec = match code_publish_to_publish_spec(spec, cfg) {
                    Ok(s) => s,
                    Err(err) => {
                        drop(renew_guard);
                        drop(ev_tx);
                        let _ = ev_forwarder.await;
                        let _ = lease_client
                            .complete_mandate_lease(CompleteMandateLeaseRequest {
                                lease_id: lease_id.clone(),
                                node_id: node_id.to_string(),
                                boot_id: boot_id.to_string(),
                                outcome: buffa::EnumValue::Known(MandateOutcome::Failed),
                                summary: Some(format!("Invalid CodePublishSpec: {err}")),
                                output_artifacts: Vec::new(),
                                usage: MessageField::some(BudgetUsage {
                                    wall_ms: started.elapsed().as_millis() as u64,
                                    ..Default::default()
                                }),
                                completed_at: MessageField::some(now_ts()),
                                ..Default::default()
                            })
                            .await;
                        return Ok(());
                    }
                };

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

                let staging_root = cfg.work_root.join("publish");
                let pub_res = tokio::task::spawn_blocking(move || {
                    execute_code_publish(&publish_spec, &patch_bytes, &staging_root)
                })
                .await
                .map_err(|e| Error::Other(format!("publish worker join error: {e}")))?;

                match pub_res {
                    Ok(published) => {
                        let branch_ref = ArtifactRef {
                            artifact_id: uuid::Uuid::new_v4().to_string(),
                            kind: buffa::EnumValue::Known(ArtifactKind::Url),
                            uri: published.pushed_uri.clone(),
                            title: Some(format!("Published branch {}", published.target_branch)),
                            trust_level: buffa::EnumValue::Known(TrustLevel::Verified),
                            created_at: MessageField::some(now_ts()),
                            ..Default::default()
                        };
                        let _ = spool_client
                            .acknowledge_spool_ingest(AcknowledgeSpoolIngestRequest {
                                spool_id: spec.patch_spool_id.clone(),
                                node_id: node_id.to_string(),
                                boot_id: boot_id.to_string(),
                                ingested_doc_ref: MessageField::some(branch_ref.clone()),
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
                            vec![branch_ref],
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
                MandateOutcome::Failed,
                Some("Unsupported mandate spec on this orgy runner".into()),
                Vec::new(),
            ),
        }
    };

    // 停止后台续租协程并排空所有实时事件后再提交结算
    drop(renew_guard);
    drop(ev_tx);
    let _ = ev_forwarder.await;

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
                quota_usages,
                ..Default::default()
            }),
            completed_at: MessageField::some(now_ts()),
            ..Default::default()
        })
        .await
        .map_err(|e| Error::Config(format!("CompleteMandateLease 失败: {e}")))?;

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

    #[test]
    fn 租约守卫在提前退出时自动释放槽位与取消标记() {
        let active = Arc::new(Mutex::new(HashSet::from(["lease-1".to_string()])));
        let cancelled = Arc::new(Mutex::new(HashSet::from(["lease-1".to_string()])));
        {
            let _guard = LeaseActiveGuard {
                lease_id: "lease-1".into(),
                active_leases: Arc::clone(&active),
                cancelled_leases: Arc::clone(&cancelled),
            };
            assert!(active.lock().unwrap().contains("lease-1"));
        }
        assert!(active.lock().unwrap().is_empty());
        assert!(cancelled.lock().unwrap().is_empty());
    }
}
