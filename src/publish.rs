//! M1.2 阶段二无状态跨节点发布执行器（`CodePublishExecutor`）：
//!
//! 任何具备 `git.publish` 能力的在线 `orgy` 节点都可拉取 `CodePublishSpec`：
//! 1. 强校验从 `ordo` Spool 下载的 Patch 的 SHA-256 与审批指纹分毫不差（防 TOCTOU）；
//! 2. 拦截 `.git/` 路径、路径穿越 `..`、符号链接 `mode 120000` 与二进制补丁；
//! 3. 在宿主机**全新干净临时目录** `git clone` → `git checkout -b <target_branch>` →
//!    `git apply --check` → `git apply` → `git commit` → `git push origin <target_branch>`；
//! 4. 绝不碰阶段一可能被污染过的任何容器工作目录。

use std::fs;
use std::path::Path;

use yezelhlev::ordo::orgy::v1::CodePublishSpec;

use crate::error::{Error, Result};
use crate::patch_guard::{hardened_git_command, validate_patch_safety};

#[derive(Debug, Clone)]
pub struct PublishOutcome {
    pub target_branch: String,
    pub commit_sha: String,
    pub pushed_uri: String,
}

/// 在宿主机全新干净目录中校验指纹、应用已审批 Patch 并推送目标分支。
pub fn execute_code_publish(
    spec: &CodePublishSpec,
    patch_bytes: &[u8],
    staging_root: &Path,
) -> Result<PublishOutcome> {
    let expected_fp = spec
        .expected_patch_fingerprint
        .as_option()
        .ok_or_else(|| Error::Config("CodePublishSpec 缺少 expected_patch_fingerprint".into()))?;

    // 1. 强制校验 SHA-256 指纹与安全白名单（防 TOCTOU / .git 污染 / symlink）
    let verified_patch = validate_patch_safety(patch_bytes, &expected_fp.value)?;
    if verified_patch.trim().is_empty() {
        return Err(Error::Config("已审批 Patch 内容为空，拒绝发布".into()));
    }

    let work_root = staging_root.join(format!("publish-{}", uuid::Uuid::new_v4()));
    let repo_dir = work_root.join("clean-clone");
    let patch_file = work_root.join("verified.patch");
    fs::create_dir_all(&work_root)?;
    fs::write(&patch_file, &verified_patch)?;

    let publish_res = (|| -> Result<PublishOutcome> {
        // 2. 全新干净克隆目标仓库
        run_git_checked(
            None,
            &[
                "clone",
                "--branch",
                &spec.base_ref,
                "--single-branch",
                &spec.repo_url,
                &repo_dir.to_string_lossy(),
            ],
        )?;

        // 3. 切出目标分支并配置提交身份
        run_git_checked(Some(&repo_dir), &["checkout", "-b", &spec.target_branch])?;
        run_git_checked(Some(&repo_dir), &["config", "user.name", "ninpocho-orgy"])?;
        run_git_checked(
            Some(&repo_dir),
            &["config", "user.email", "orgy@ninpocho.local"],
        )?;

        // 4. 先 --check 再 apply，确保零静默损坏
        let patch_path_str = patch_file.to_string_lossy().into_owned();
        run_git_checked(Some(&repo_dir), &["apply", "--check", &patch_path_str])?;
        run_git_checked(Some(&repo_dir), &["apply", &patch_path_str])?;

        // 5. 提交并推送至远端分支
        run_git_checked(Some(&repo_dir), &["add", "-A"])?;
        let commit_msg = match &spec.pr_body {
            Some(body) if !body.trim().is_empty() => format!("{}\n\n{}", spec.pr_title, body),
            _ => spec.pr_title.clone(),
        };
        run_git_checked(Some(&repo_dir), &["commit", "-m", &commit_msg])?;

        let commit_sha = run_git_checked(Some(&repo_dir), &["rev-parse", "HEAD"])?
            .trim()
            .to_string();

        run_git_checked(
            Some(&repo_dir),
            &["push", "origin", &format!("HEAD:refs/heads/{}", spec.target_branch)],
        )?;

        let pushed_uri = format!("{}#refs/heads/{}", spec.repo_url, spec.target_branch);
        Ok(PublishOutcome {
            target_branch: spec.target_branch.clone(),
            commit_sha,
            pushed_uri,
        })
    })();

    let _ = fs::remove_dir_all(&work_root);
    publish_res
}

fn run_git_checked(cwd: Option<&Path>, args: &[&str]) -> Result<String> {
    let out = hardened_git_command(cwd).args(args).output()?;
    if !out.status.success() {
        return Err(Error::Git {
            cmd: format!("git {}", args.join(" ")),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use buffa::MessageField;
    use yezelhlev::common::v1::{ContentFingerprint, HashAlgorithm};
    use crate::patch_guard::{
        DEFAULT_MAX_PATCH_BYTES, extract_tainted_diff, prepare_isolated_repo_snapshots,
    };

    #[test]
    fn 跨节点无状态发布校验指纹并在干净目录应用推送至远端() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp")
            .join(format!("publish-e2e-{}", uuid::Uuid::new_v4()));
        let bare_remote = root.join("remote.git");
        let seed = root.join("seed");
        fs::create_dir_all(&bare_remote).unwrap();
        fs::create_dir_all(&seed).unwrap();

        // 1. 建一个真实本地 bare 远端并推入 master 初始提交
        run_git_checked(Some(&bare_remote), &["init", "--bare", "-b", "master"]).unwrap();
        run_git_checked(Some(&seed), &["init", "-b", "master"]).unwrap();
        run_git_checked(Some(&seed), &["config", "user.name", "seed"]).unwrap();
        run_git_checked(Some(&seed), &["config", "user.email", "seed@local"]).unwrap();
        fs::write(seed.join("README.md"), "initial\n").unwrap();
        run_git_checked(Some(&seed), &["add", "-A"]).unwrap();
        run_git_checked(Some(&seed), &["commit", "-m", "initial commit"]).unwrap();
        run_git_checked(
            Some(&seed),
            &["remote", "add", "origin", &bare_remote.to_string_lossy()],
        )
        .unwrap();
        run_git_checked(Some(&seed), &["push", "-u", "origin", "master"]).unwrap();

        // 2. 模拟节点 A 在隔离快照改代码并提取无 .git Patch
        let clean_base = root.join("nodeA-base");
        let sandbox = root.join("nodeA-sandbox");
        prepare_isolated_repo_snapshots(
            &bare_remote.to_string_lossy(),
            "master",
            &root.join("nodeA-stage"),
            &clean_base,
            &sandbox,
            true,
        )
        .unwrap();
        fs::write(sandbox.join("README.md"), "initial\napproved change\n").unwrap();
        let extracted = extract_tainted_diff(&clean_base, &sandbox, DEFAULT_MAX_PATCH_BYTES).unwrap();

        // 销毁节点 A 的整个工作区（模拟节点 A 休眠/关机）
        let _ = fs::remove_dir_all(&clean_base);
        let _ = fs::remove_dir_all(&sandbox);

        let spec = CodePublishSpec {
            repo_url: bare_remote.to_string_lossy().into_owned(),
            base_ref: "master".into(),
            target_branch: "agent/fix-readme".into(),
            patch_spool_id: uuid::Uuid::new_v4().to_string(),
            expected_patch_fingerprint: MessageField::some(ContentFingerprint {
                algorithm: buffa::EnumValue::Known(HashAlgorithm::Sha256),
                value: extracted.sha256_hex.clone(),
                ..Default::default()
            }),
            pr_title: "docs: update README via approved CodePublishSpec".into(),
            pr_body: Some("Verified by reviewer".into()),
            draft: true,
            allow_pr_creation: true,
            ..Default::default()
        };

        // 3. 篡改 1 字节 -> 必须被 TOCTOU 指纹校验拦截
        let mut tampered = extracted.unified_diff.as_bytes().to_vec();
        tampered.push(b' ');
        assert!(execute_code_publish(&spec, &tampered, &root.join("nodeB")).is_err());

        // 4. 节点 B 持原版 Patch -> 全新干净目录 apply + push 成功
        let published = execute_code_publish(
            &spec,
            extracted.unified_diff.as_bytes(),
            &root.join("nodeB"),
        )
        .unwrap();
        assert_eq!(published.target_branch, "agent/fix-readme");
        assert!(!published.commit_sha.is_empty());

        // 5. 验证 bare 远端确实收到了新分支与正确文件内容
        let show = run_git_checked(
            Some(&bare_remote),
            &["show", "refs/heads/agent/fix-readme:README.md"],
        )
        .unwrap();
        assert_eq!(show, "initial\napproved change\n");

        let _ = fs::remove_dir_all(&root);
    }
}
