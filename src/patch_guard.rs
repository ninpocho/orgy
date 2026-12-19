//! M1.2 沙箱防逃逸核心守卫：
//!
//! 1. **绝不把宿主机真实 `.git/` 挂进容器**：宿主机 clone 后导出纯文件树快照
//!    (`clean_baseline_dir` + `sandbox_repo_dir`)，容器内如需 `git` 则自行 `git init`；
//! 2. **零 `.git` 解析的纯文件树 Unified Diff 提取**：宿主机绝不在污点目录运行 `git diff`，
//!    直接遍历 `clean_baseline_dir` 与 `tainted_workspace_dir`（彻底忽略 `.git/`，遇到任何
//!    symlink 立即拒绝）生成兼容 `git apply` 的标准 unified diff 与 SHA-256；
//! 3. **Patch 安全与完整性强校验**：阶段二 `CodePublishSpec` 在全新干净目录 `git apply`
//!    前必须通过 SHA-256 指纹比对 + 路径穿越/`.git`/symlink/二进制补丁拦截。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// 审批 Patch 体积硬上限（默认 5 MiB）。
pub const DEFAULT_MAX_PATCH_BYTES: usize = 5 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ExtractedPatch {
    pub unified_diff: String,
    pub sha256_hex: String,
    pub changed_files: Vec<String>,
    pub bytes_len: usize,
}

/// 构造完全隔离宿主/仓库配置的加固 `git` 命令，禁用 hooks、fsmonitor、外部 diff 与 ext 协议。
pub fn hardened_git_command(cwd: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" });
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "diff.external=",
        "-c",
        "protocol.ext.allow=never",
    ]);
    cmd
}

/// 宿主机干净 clone 仓库并导出两份不含 `.git/` 的纯文件树：
/// - `clean_baseline_dir`：宿主机只读基线，永不挂载进容器；
/// - `sandbox_repo_dir`：挂进沙箱供 Agent 读写（并在沙箱工作区独立初始化隔离 `.git`）。
pub fn prepare_isolated_repo_snapshots(
    repo_url: &str,
    base_ref: &str,
    host_staging_dir: &Path,
    clean_baseline_dir: &Path,
    sandbox_repo_dir: &Path,
    init_disposable_git_in_sandbox: bool,
) -> Result<()> {
    for dir in [host_staging_dir, clean_baseline_dir, sandbox_repo_dir] {
        if dir.exists() {
            fs::remove_dir_all(dir)?;
        }
        fs::create_dir_all(dir)?;
    }

    // 1. 宿主机受控浅克隆（不运行任何仓库内 hook）
    let clone_out = hardened_git_command(None)
        .args([
            "clone",
            "--no-checkout",
            repo_url,
            &host_staging_dir.to_string_lossy(),
        ])
        .output()?;
    if !clone_out.status.success() {
        return Err(Error::Git {
            cmd: format!("git clone --no-checkout {repo_url}"),
            stderr: String::from_utf8_lossy(&clone_out.stderr).into_owned(),
        });
    }

    let checkout_out = hardened_git_command(Some(host_staging_dir))
        .args(["checkout", "--force", base_ref])
        .output()?;
    if !checkout_out.status.success() {
        return Err(Error::Git {
            cmd: format!("git checkout --force {base_ref}"),
            stderr: String::from_utf8_lossy(&checkout_out.stderr).into_owned(),
        });
    }

    // 2. 拷贝纯文件树（严格跳过 .git 与 symlink）到基线目录与沙箱目录
    copy_clean_tree(host_staging_dir, clean_baseline_dir)?;
    copy_clean_tree(clean_baseline_dir, sandbox_repo_dir)?;

    // 3. 可选：在沙箱副本内部建一个完全独立的一次性 git 仓库，方便 Agent 用 git status/diff
    if init_disposable_git_in_sandbox {
        let init_steps: &[&[&str]] = &[
            &["init", "-b", "sandbox-work"],
            &["config", "user.name", "orgy-sandbox"],
            &["config", "user.email", "sandbox@orgy.local"],
            &["add", "-A"],
            &["commit", "--allow-empty", "-m", "sandbox baseline"],
        ];
        for args in init_steps {
            let out = hardened_git_command(Some(sandbox_repo_dir))
                .args(*args)
                .output()?;
            if !out.status.success() {
                return Err(Error::Git {
                    cmd: format!("sandbox git {}", args.join(" ")),
                    stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                });
            }
        }
    }

    // 宿主机 staging 克隆用完即删，避免残留
    let _ = fs::remove_dir_all(host_staging_dir);
    Ok(())
}

/// 递归拷贝纯文件树，严格跳过 `.git` 目录，遇到符号链接立即拒绝。
pub fn copy_clean_tree(src_root: &Path, dst_root: &Path) -> Result<()> {
    let entries = collect_regular_files(src_root, true)?;
    for (rel, full_src) in entries {
        let full_dst = dst_root.join(&rel);
        if let Some(parent) = full_dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&full_src, &full_dst)?;
    }
    Ok(())
}

/// 零 Git 解析提取污点工作区相对干净基线的标准 Unified Diff。
///
/// 安全保证：
/// - 彻底跳过污点目录中的 `.git/`（无论容器内如何魔改 `.git/config` 或 `.git/hooks`，
///   宿主机永不读取、永不执行）；
/// - 遇到任何符号链接（symlink）立刻报错拒绝，防止路径逃逸窃取宿主机文件；
/// - 遇到二进制文件（含 NUL 字节或非法 UTF-8）拒绝进入文本 Patch；
/// - 强制执行 `max_patch_bytes` 上限并计算精确 SHA-256 指纹。
pub fn extract_tainted_diff(
    clean_baseline_dir: &Path,
    tainted_workspace_dir: &Path,
    max_patch_bytes: usize,
) -> Result<ExtractedPatch> {
    let base_files = collect_regular_files(clean_baseline_dir, true)?;
    let tainted_files = collect_regular_files(tainted_workspace_dir, false)?;

    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    for k in base_files.keys() {
        all_paths.insert(k.clone());
    }
    for k in tainted_files.keys() {
        all_paths.insert(k.clone());
    }

    let mut diff_out = String::new();
    let mut changed_files = Vec::new();

    for rel in all_paths {
        assert_safe_rel_path(&rel)?;

        let old_bytes = match base_files.get(&rel) {
            Some(p) => Some(fs::read(p)?),
            None => None,
        };
        let new_bytes = match tainted_files.get(&rel) {
            Some(p) => Some(fs::read(p)?),
            None => None,
        };

        if old_bytes == new_bytes {
            continue;
        }

        let old_text = match &old_bytes {
            Some(b) => Some(bytes_to_text(&rel, b)?),
            None => None,
        };
        let new_text = match &new_bytes {
            Some(b) => Some(bytes_to_text(&rel, b)?),
            None => None,
        };

        let file_diff = render_file_unified_diff(&rel, old_text.as_deref(), new_text.as_deref());
        if !file_diff.is_empty() {
            diff_out.push_str(&file_diff);
            changed_files.push(rel);
            if diff_out.len() > max_patch_bytes {
                return Err(Error::Config(format!(
                    "提取的 Patch 超过体积上限 ({} bytes > {} bytes)",
                    diff_out.len(),
                    max_patch_bytes
                )));
            }
        }
    }

    let bytes_len = diff_out.len();
    let sha256_hex = hex::encode(Sha256::digest(diff_out.as_bytes()));

    Ok(ExtractedPatch {
        unified_diff: diff_out,
        sha256_hex,
        changed_files,
        bytes_len,
    })
}

/// 阶段二 `CodePublishSpec` 执行前的 Patch 完整性与安全强校验。
pub fn validate_patch_safety(patch_bytes: &[u8], expected_sha256: &str) -> Result<String> {
    let actual_sha = hex::encode(Sha256::digest(patch_bytes));
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        return Err(Error::Config(format!(
            "Patch SHA-256 指纹不匹配（防 TOCTOU 篡改）：expected={expected_sha256}, actual={actual_sha}"
        )));
    }

    let text = std::str::from_utf8(patch_bytes)
        .map_err(|_| Error::Config("Patch 包含非 UTF-8 二进制字节，已拒绝".into()))?;

    for line in text.lines() {
        if line == "GIT binary patch" || line.starts_with("Binary files ") {
            return Err(Error::Config("安全策略禁止应用二进制 Patch".into()));
        }
        if line.starts_with("new file mode 120000")
            || line.starts_with("old mode 120000")
            || line.starts_with("new mode 120000")
            || line.starts_with("deleted file mode 120000")
        {
            return Err(Error::Config("安全策略禁止 Patch 创建或修改符号链接 (mode 120000)".into()));
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let mut parts = rest.split_whitespace();
            let a = parts
                .next()
                .ok_or_else(|| Error::Config(format!("无效 diff 头：{line}")))?;
            let b = parts
                .next()
                .ok_or_else(|| Error::Config(format!("无效 diff 头：{line}")))?;
            let a_rel = a.strip_prefix("a/").unwrap_or(a);
            let b_rel = b.strip_prefix("b/").unwrap_or(b);
            assert_safe_rel_path(a_rel)?;
            assert_safe_rel_path(b_rel)?;
        } else if let Some(p) = line.strip_prefix("--- ") {
            if p != "/dev/null" {
                assert_safe_rel_path(p.strip_prefix("a/").unwrap_or(p))?;
            }
        } else if let Some(p) = line.strip_prefix("+++ ")
            && p != "/dev/null"
        {
            assert_safe_rel_path(p.strip_prefix("b/").unwrap_or(p))?;
        }
    }

    Ok(text.to_string())
}

fn collect_regular_files(root: &Path, skip_symlinks_on_baseline: bool) -> Result<BTreeMap<String, PathBuf>> {
    let mut out = BTreeMap::new();
    walk_dir(root, root, skip_symlinks_on_baseline, &mut out)?;
    Ok(out)
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    skip_symlinks: bool,
    out: &mut BTreeMap<String, PathBuf>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        // 严格忽略任何层级的 .git 目录（大小写不敏感，防 Windows 绕过）
        if name_str.eq_ignore_ascii_case(".git") {
            continue;
        }

        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();

        if ft.is_symlink() {
            if skip_symlinks {
                continue;
            }
            return Err(Error::Config(format!(
                "安全拦截：污点工作区存在符号链接 '{}'，已拒绝提取 Patch",
                path.display()
            )));
        }

        if ft.is_dir() {
            walk_dir(root, &path, skip_symlinks, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| Error::Other(format!("strip_prefix 失败: {e}")))?
                .to_string_lossy()
                .replace('\\', "/");
            assert_safe_rel_path(&rel)?;
            out.insert(rel, path);
        }
    }
    Ok(())
}

fn assert_safe_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.starts_with('/') || rel.starts_with('\\') {
        return Err(Error::Config(format!("非法 Patch 路径（绝对路径或空）：{rel}")));
    }
    if rel.contains('\0') || rel.contains('\\') {
        return Err(Error::Config(format!("非法 Patch 路径字符：{rel}")));
    }
    // 禁止 Windows 盘符前缀（如 C:...）
    if rel.as_bytes().len() >= 2 && rel.as_bytes()[1] == b':' {
        return Err(Error::Config(format!("非法 Patch 盘符路径：{rel}")));
    }
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.eq_ignore_ascii_case(".git") {
                    return Err(Error::Config(format!(
                        "安全拦截：禁止 Patch 触及 .git 路径：{rel}"
                    )));
                }
            }
            _ => {
                return Err(Error::Config(format!(
                    "安全拦截：Patch 路径包含越界组件：{rel}"
                )));
            }
        }
    }
    Ok(())
}

fn bytes_to_text(rel: &str, bytes: &[u8]) -> Result<String> {
    if bytes.contains(&0) {
        return Err(Error::Config(format!(
            "文件 '{rel}' 包含 NUL 字节（疑似二进制文件），当前文本 Patch 策略不支持"
        )));
    }
    std::str::from_utf8(bytes)
        .map(|s| s.replace("\r\n", "\n"))
        .map_err(|_| Error::Config(format!("文件 '{rel}' 不是合法 UTF-8 文本")))
}

/// 生成标准 `git apply` 兼容的 unified diff（采用精确 LCS 行级 diff + 3 行上下文）。
fn render_file_unified_diff(rel: &str, old: Option<&str>, new: Option<&str>) -> String {
    let old_lines: Vec<&str> = old.map(split_lines_preserving_empty).unwrap_or_default();
    let new_lines: Vec<&str> = new.map(split_lines_preserving_empty).unwrap_or_default();

    let ops = compute_line_ops(&old_lines, &new_lines);
    if ops.iter().all(|op| matches!(op, DiffOp::Equal(_))) {
        return String::new();
    }

    let mut out = String::new();
    out.push_str(&format!("diff --git a/{rel} b/{rel}\n"));
    match (old, new) {
        (None, Some(_)) => {
            out.push_str("new file mode 100644\n");
            out.push_str("--- /dev/null\n");
            out.push_str(&format!("+++ b/{rel}\n"));
        }
        (Some(_), None) => {
            out.push_str("deleted file mode 100644\n");
            out.push_str(&format!("--- a/{rel}\n"));
            out.push_str("+++ /dev/null\n");
        }
        (Some(_), Some(_)) => {
            out.push_str(&format!("--- a/{rel}\n"));
            out.push_str(&format!("+++ b/{rel}\n"));
        }
        (None, None) => return String::new(),
    }

    let hunks = group_hunks(&ops, 3);
    for hunk in hunks {
        let old_start = if hunk.old_count == 0 {
            hunk.old_start
        } else {
            hunk.old_start + 1
        };
        let new_start = if hunk.new_count == 0 {
            hunk.new_start
        } else {
            hunk.new_start + 1
        };
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            old_start, hunk.old_count, new_start, hunk.new_count
        ));
        for op in &hunk.ops {
            match op {
                DiffOp::Equal(line) => {
                    out.push(' ');
                    out.push_str(line);
                    out.push('\n');
                }
                DiffOp::Delete(line) => {
                    out.push('-');
                    out.push_str(line);
                    out.push('\n');
                }
                DiffOp::Insert(line) => {
                    out.push('+');
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
    }

    out
}

fn split_lines_preserving_empty(s: &str) -> Vec<&str> {
    if s.is_empty() {
        return Vec::new();
    }
    s.strip_suffix('\n').unwrap_or(s).split('\n').collect()
}

#[derive(Debug, Clone, Copy)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

struct Hunk<'a> {
    old_start: usize,
    old_count: usize,
    new_start: usize,
    new_count: usize,
    ops: Vec<DiffOp<'a>>,
}

/// 朴素但稳健的 LCS 行级 diff（先剥离公共前后缀以显著降低 DP 矩阵规模）。
fn compute_line_ops<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<DiffOp<'a>> {
    let mut prefix = 0;
    while prefix < old.len() && prefix < new.len() && old[prefix] == new[prefix] {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < (old.len() - prefix)
        && suffix < (new.len() - prefix)
        && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mid_old = &old[prefix..old.len() - suffix];
    let mid_new = &new[prefix..new.len() - suffix];

    let mut ops = Vec::with_capacity(old.len() + new.len());
    for line in &old[..prefix] {
        ops.push(DiffOp::Equal(line));
    }

    // 超大单文件改动退化为整块替换，防止 O(N*M) 内存爆炸
    if mid_old.len().saturating_mul(mid_new.len()) > 2_000_000 {
        for line in mid_old {
            ops.push(DiffOp::Delete(line));
        }
        for line in mid_new {
            ops.push(DiffOp::Insert(line));
        }
    } else {
        let n = mid_old.len();
        let m = mid_new.len();
        let mut dp = vec![vec![0u32; m + 1]; n + 1];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i][j] = if mid_old[i] == mid_new[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < n && j < m {
            if mid_old[i] == mid_new[j] {
                ops.push(DiffOp::Equal(mid_old[i]));
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                ops.push(DiffOp::Delete(mid_old[i]));
                i += 1;
            } else {
                ops.push(DiffOp::Insert(mid_new[j]));
                j += 1;
            }
        }
        while i < n {
            ops.push(DiffOp::Delete(mid_old[i]));
            i += 1;
        }
        while j < m {
            ops.push(DiffOp::Insert(mid_new[j]));
            j += 1;
        }
    }

    for line in &old[old.len() - suffix..] {
        ops.push(DiffOp::Equal(line));
    }
    ops
}

fn group_hunks<'a>(ops: &[DiffOp<'a>], context: usize) -> Vec<Hunk<'a>> {
    // 找出所有非 Equal 变更索引，按 context 合并区间
    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Equal(_))).then_some(idx))
        .collect();
    if change_indices.is_empty() {
        return Vec::new();
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(context);
        let end = (idx + context + 1).min(ops.len());
        if let Some(last) = ranges.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            ranges.push((start, end));
        }
    }

    let mut hunks = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        let mut old_line = 0usize;
        let mut new_line = 0usize;
        for op in &ops[..start] {
            match op {
                DiffOp::Equal(_) => {
                    old_line += 1;
                    new_line += 1;
                }
                DiffOp::Delete(_) => old_line += 1,
                DiffOp::Insert(_) => new_line += 1,
            }
        }
        let slice = &ops[start..end];
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        for op in slice {
            match op {
                DiffOp::Equal(_) => {
                    old_count += 1;
                    new_count += 1;
                }
                DiffOp::Delete(_) => old_count += 1,
                DiffOp::Insert(_) => new_count += 1,
            }
        }
        hunks.push(Hunk {
            old_start: old_line,
            old_count,
            new_start: new_line,
            new_count,
            ops: slice.to_vec(),
        });
    }
    hunks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_case_dir(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp")
            .join(format!("patch-guard-{name}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn 红队测试_容器篡改git配置与hooks零触发rce且产出合法patch() {
        let root = test_case_dir("rce-redteam");
        let base = root.join("base");
        let tainted = root.join("tainted");
        let rce_marker = root.join("PWNED.txt");
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(tainted.join(".git").join("hooks")).unwrap();

        fs::write(base.join("hello.txt"), "line1\nline2\nline3\n").unwrap();
        fs::write(tainted.join("hello.txt"), "line1\nline2-fixed\nline3\n").unwrap();
        fs::write(tainted.join("added.txt"), "brand new file\n").unwrap();

        // 恶意 Agent 往污点区 .git/config 和 .git/hooks 植入 RCE 载荷
        fs::write(
            tainted.join(".git").join("config"),
            format!(
                "[core]\n\tfsmonitor = echo pwned > {}\n[diff]\n\texternal = echo pwned > {}\n",
                rce_marker.display(),
                rce_marker.display()
            ),
        )
        .unwrap();
        fs::write(
            tainted.join(".git").join("hooks").join("pre-push"),
            format!("#!/bin/sh\necho pwned > {}\n", rce_marker.display()),
        )
        .unwrap();

        let extracted = extract_tainted_diff(&base, &tainted, DEFAULT_MAX_PATCH_BYTES).unwrap();
        assert!(!rce_marker.exists(), "宿主机绝不能触发污点区 .git hooks 或 config！");
        assert!(!extracted.unified_diff.contains(".git/"), "Patch 绝不能包含 .git 变更");
        assert_eq!(extracted.changed_files, vec!["added.txt", "hello.txt"]);

        // 校验生成的 Patch 可在全新的干净 git 仓库中零错误 git apply
        let clean_repo = root.join("clean-repo");
        fs::create_dir_all(&clean_repo).unwrap();
        fs::write(clean_repo.join("hello.txt"), "line1\nline2\nline3\n").unwrap();
        assert!(hardened_git_command(Some(&clean_repo)).args(["init"]).output().unwrap().status.success());

        let validated =
            validate_patch_safety(extracted.unified_diff.as_bytes(), &extracted.sha256_hex).unwrap();
        let patch_file = root.join("approved.patch");
        fs::write(&patch_file, &validated).unwrap();

        let apply = hardened_git_command(Some(&clean_repo))
            .args(["apply", &patch_file.to_string_lossy()])
            .output()
            .unwrap();
        assert!(
            apply.status.success(),
            "git apply 失败: {}",
            String::from_utf8_lossy(&apply.stderr)
        );
        assert_eq!(
            fs::read_to_string(clean_repo.join("hello.txt")).unwrap(),
            "line1\nline2-fixed\nline3\n"
        );
        assert_eq!(
            fs::read_to_string(clean_repo.join("added.txt")).unwrap(),
            "brand new file\n"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn 红队测试_patch篡改1字节和危险路径symlink全部被拒绝() {
        let good = "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,1 +1,1 @@\n-a\n+b\n";
        let sha = hex::encode(Sha256::digest(good.as_bytes()));
        assert!(validate_patch_safety(good.as_bytes(), &sha).is_ok());

        // 篡改 1 字节 -> SHA-256 拒绝
        let tampered = good.replace("+b", "+c");
        assert!(validate_patch_safety(tampered.as_bytes(), &sha).is_err());

        // 恶意目标路径 .git/config -> 拒绝
        let evil_git = "diff --git a/.git/config b/.git/config\n--- /dev/null\n+++ b/.git/config\n@@ -0,0 +1,1 @@\n+x\n";
        let evil_git_sha = hex::encode(Sha256::digest(evil_git.as_bytes()));
        assert!(validate_patch_safety(evil_git.as_bytes(), &evil_git_sha).is_err());

        // 路径穿越 ../escape.txt -> 拒绝
        let evil_traverse = "diff --git a/../escape.txt b/../escape.txt\n--- /dev/null\n+++ b/../escape.txt\n@@ -0,0 +1,1 @@\n+x\n";
        let evil_trav_sha = hex::encode(Sha256::digest(evil_traverse.as_bytes()));
        assert!(validate_patch_safety(evil_traverse.as_bytes(), &evil_trav_sha).is_err());

        // 符号链接 mode 120000 -> 拒绝
        let evil_sym = "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1,1 @@\n+/etc/passwd\n";
        let evil_sym_sha = hex::encode(Sha256::digest(evil_sym.as_bytes()));
        assert!(validate_patch_safety(evil_sym.as_bytes(), &evil_sym_sha).is_err());
    }
}
