//! Phase 1 控制面接入骨架：基于 `yezelhlev` ConnectRPC 契约对接 `ordo`。
//!
//! 负责构造本节点的 `RegisterRunnerRequest` 能力宣告，并为后续 M1.1/M1.2 的
//! `SandboxDriver`（Docker / Worktree）与 `HarnessAdapter`（dsh / agy）提供抽象边界。

use yezelhlev::ordo::orgy::v1::{RegisterRunnerRequest, RunnerProfile};

/// 构造默认本地执行节点的注册请求（用于 M1.1 出站控制面联调）。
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
