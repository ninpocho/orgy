//! 原生 Git 隔离工作区准备、补丁提取与安全校验守卫：
//!
//! 1. **加固参数的原生 Git 工作区**：本地仓库优先 `git clone --local`（秒级硬链接且
//!    `.git` 位于沙箱目录内，规避 Windows `dsh --add-dir` ACL 限制），远端走 `git clone`；
//!    检出基线后移除 `origin` 写远端，确保沙箱内绝不会意外 `git push`；
//! 2. **遵守 `.gitignore` 的原生 `git diff` 提取**：不再自研 LCS diff，彻底消除构建产物
//!    （`target/`、`node_modules/`）污染，支持按需显式允许合法二进制改动（`--binary`），
//!    并产出结构化变更统计（新增/修改/删除/重命名/二进制与增删行数）；
//! 3. **Patch 完整性与轻量护栏**：发布前强制校验 SHA-256，拦截 `.git/`、路径穿越 `..`、
//!    符号链接 `mode 120000` 与未授权的二进制补丁。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// 审批 Patch 体积硬上限（默认 5 MiB）。
pub const DEFAULT_MAX_PATCH_BYTES: usize = 5 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileChangeKind {
    Added,
    Modified,
    Deleted,
    Renamed,
    TypeChanged,
}

impl FileChangeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Added => "ADDED",
            Self::Modified => "MODIFIED",
            Self::Deleted => "DELETED",
            Self::Renamed => "RENAMED",
            Self::TypeChanged => "TYPE_CHANGED",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChangeStat {
    pub path: String,
    pub old_path: Option<String>,
    pub kind: FileChangeKind,
    pub is_binary: bool,
    pub insertions: Option<usize>,
    pub deletions: Option<usize>,
}

/// Diff 提取与护栏策略（第一版保持轻量，预留路径规则等扩展口）。
#[derive(Debug, Clone)]
pub struct DiffOptions {
    pub max_patch_bytes: usize,
    /// 是否允许合法的二进制文件改动（默认 `false`；开启后以 `git diff --binary` 生成补丁）。
    pub allow_binary: bool,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            max_patch_bytes: DEFAULT_MAX_PATCH_BYTES,
            allow_binary: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExtractedPatch {
    pub unified_diff: String,
    pub sha256_hex: String,
    pub changed_files: Vec<String>,
    pub file_stats: Vec<FileChangeStat>,
    pub bytes_len: usize,
    pub has_binary: bool,
}

impl ExtractedPatch {
    pub fn deleted_files(&self) -> Vec<&FileChangeStat> {
        self.file_stats
            .iter()
            .filter(|s| s.kind == FileChangeKind::Deleted)
            .collect()
    }

    pub fn total_insertions(&self) -> usize {
        self.file_stats.iter().filter_map(|s| s.insertions).sum()
    }

    pub fn total_deletions(&self) -> usize {
        self.file_stats.iter().filter_map(|s| s.deletions).sum()
    }
}

/// 构造隔离宿主/仓库危险配置的加固 `git` 命令，禁用 hooks、fsmonitor、外部 diff 与 ext 协议。
pub fn hardened_git_command(cwd: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env(
        "GIT_CONFIG_GLOBAL",
        if cfg!(windows) { "NUL" } else { "/dev/null" },
    );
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
        "-c",
        "core.quotePath=false",
    ]);
    cmd
}

/// 校验 Git 分支名/引用名，拒绝空值、前导 `-`（防参数注入）、控制字符与非法模式。
pub fn validate_git_ref_name(name: &str, label: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed != name {
        return Err(Error::Config(format!(
            "非法 {label}：不能为空或包含首尾空白"
        )));
    }
    if trimmed.starts_with('-') {
        return Err(Error::Config(format!(
            "非法 {label} '{trimmed}'：禁止以 '-' 开头"
        )));
    }
    if trimmed.contains("..")
        || trimmed.contains("@{")
        || trimmed.contains('\\')
        || trimmed.ends_with('/')
        || trimmed.ends_with('.')
        || trimmed.ends_with(".lock")
        || trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, ' ' | '~' | '^' | ':' | '?' | '*' | '['))
    {
        return Err(Error::Config(format!(
            "非法 {label} '{trimmed}'：包含不允许的 Git 引用字符"
        )));
    }
    Ok(())
}

/// 准备一个隔离的原生 Git 工作区，返回检出后的基线提交 SHA（`base_sha`）。
///
/// - 本地路径优先使用 `git clone --local`（共享对象库硬链接、创建极快，且 `.git` 位于工作区内部）；
/// - 远端 URL 使用标准 `git clone`；
/// - 检出 `base_ref` 后移除 `origin` 远端，并配置临时提交身份，防止沙箱内意外向远端推送。
pub fn prepare_isolated_repo(
    repo_url: &str,
    base_ref: &str,
    workspace_dir: &Path,
) -> Result<String> {
    validate_git_ref_name(base_ref, "base_ref")?;
    if repo_url.trim().is_empty() || repo_url.trim().starts_with('-') {
        return Err(Error::Config(format!("非法 repo_url：'{repo_url}'")));
    }

    if workspace_dir.exists() {
        fs::remove_dir_all(workspace_dir)?;
    }
    if let Some(parent) = workspace_dir.parent() {
        fs::create_dir_all(parent)?;
    }

    let is_local_repo = Path::new(repo_url).exists();
    let workspace_str = workspace_dir.to_string_lossy().into_owned();
    let mut clone_args = vec!["clone", "--no-checkout"];
    if is_local_repo {
        clone_args.push("--local");
    }
    clone_args.push("--");
    clone_args.push(repo_url);
    clone_args.push(&workspace_str);
    run_git_checked(None, &clone_args)?;

    run_git_checked(Some(workspace_dir), &["checkout", "--force", base_ref])?;

    // 移除 origin 远端，杜绝沙箱内意外 push
    let _ = hardened_git_command(Some(workspace_dir))
        .args(["remote", "remove", "origin"])
        .output();

    run_git_checked(
        Some(workspace_dir),
        &["config", "user.name", "orgy-sandbox"],
    )?;
    run_git_checked(
        Some(workspace_dir),
        &["config", "user.email", "sandbox@orgy.local"],
    )?;

    let base_sha = run_git_checked(Some(workspace_dir), &["rev-parse", "HEAD"])?
        .trim()
        .to_string();
    Ok(base_sha)
}

/// 在沙箱内部记录单轮轻量检查点 commit（遵守 `.gitignore`），便于 Reviewer 审阅每轮增量。
pub fn commit_round_checkpoint(workspace_dir: &Path, round: u32) -> Result<Option<String>> {
    run_git_checked(Some(workspace_dir), &["add", "-A"])?;
    let status = hardened_git_command(Some(workspace_dir))
        .args(["diff", "--cached", "--quiet"])
        .status()?;
    if status.success() {
        return Ok(None);
    }

    let msg = format!("orgy: round {round} checkpoint");
    run_git_checked(Some(workspace_dir), &["commit", "-m", &msg])?;
    let sha = run_git_checked(Some(workspace_dir), &["rev-parse", "HEAD"])?
        .trim()
        .to_string();
    Ok(Some(sha))
}

/// 基于加固原生 Git 从工作区提取相对 `base_sha` 的标准 Unified Diff 与结构化变更统计。
///
/// 特性：
/// - 天然尊重仓库 `.gitignore`，不会把 `target/`、`node_modules/` 等构建缓存打进 Patch；
/// - 检测二进制文件改动：默认拒绝并明确列出路径，`opts.allow_binary = true` 时通过 `--binary` 导出；
/// - 强制校验体积上限、SHA-256 指纹与基础路径安全护栏（禁 `.git/`、禁 `..`、禁 symlink）。
pub fn extract_git_diff(
    workspace_dir: &Path,
    base_sha: &str,
    opts: &DiffOptions,
) -> Result<ExtractedPatch> {
    validate_git_ref_name(base_sha, "base_sha")?;

    // 先暂存所有未忽略变更（含新建文件与删除），确保 diff 覆盖完整工作区结果
    run_git_checked(Some(workspace_dir), &["add", "-A"])?;

    let name_status_bytes = run_git_bytes(
        Some(workspace_dir),
        &["diff", "--cached", "--no-ext-diff", "--name-status", "-z", base_sha],
    )?;
    let numstat_bytes = run_git_bytes(
        Some(workspace_dir),
        &["diff", "--cached", "--no-ext-diff", "--numstat", "-z", base_sha],
    )?;

    let file_stats = combine_git_stats(&name_status_bytes, &numstat_bytes)?;
    for stat in &file_stats {
        assert_safe_rel_path(&stat.path)?;
        if let Some(old) = &stat.old_path {
            assert_safe_rel_path(old)?;
        }
    }

    let binary_paths: Vec<String> = file_stats
        .iter()
        .filter(|s| s.is_binary)
        .map(|s| s.path.clone())
        .collect();
    let has_binary = !binary_paths.is_empty();
    if has_binary && !opts.allow_binary {
        return Err(Error::Config(format!(
            "检测到二进制文件改动（{}），当前策略未开启允许二进制补丁；如确为合法变更，请启用 allow_binary / --allow-binary",
            binary_paths.join(", ")
        )));
    }

    let mut diff_args = vec!["diff", "--cached", "--no-ext-diff", "--full-index"];
    if opts.allow_binary && has_binary {
        diff_args.push("--binary");
    }
    diff_args.push(base_sha);

    let diff_bytes = run_git_bytes(Some(workspace_dir), &diff_args)?;
    if diff_bytes.len() > opts.max_patch_bytes {
        return Err(Error::Config(format!(
            "提取的 Patch 超过体积上限 ({} bytes > {} bytes)",
            diff_bytes.len(),
            opts.max_patch_bytes
        )));
    }

    let sha256_hex = hex::encode(Sha256::digest(&diff_bytes));
    let unified_diff = validate_patch_safety(&diff_bytes, &sha256_hex, opts.allow_binary)?;
    let changed_files = file_stats.iter().map(|s| s.path.clone()).collect();

    Ok(ExtractedPatch {
        bytes_len: unified_diff.len(),
        unified_diff,
        sha256_hex,
        changed_files,
        file_stats,
        has_binary,
    })
}

/// 阶段二 `CodePublishSpec` 执行前（及提取后）的 Patch 完整性与安全护栏校验。
pub fn validate_patch_safety(
    patch_bytes: &[u8],
    expected_sha256: &str,
    allow_binary: bool,
) -> Result<String> {
    let actual_sha = hex::encode(Sha256::digest(patch_bytes));
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        return Err(Error::Config(format!(
            "Patch SHA-256 指纹不匹配（防 TOCTOU 篡改）：expected={expected_sha256}, actual={actual_sha}"
        )));
    }

    let text = std::str::from_utf8(patch_bytes)
        .map_err(|_| Error::Config("Patch 包含非 UTF-8 字节，已拒绝".into()))?;

    for line in text.lines() {
        if !allow_binary && (line == "GIT binary patch" || line.starts_with("Binary files ")) {
            return Err(Error::Config(
                "安全策略禁止应用二进制 Patch（需显式开启 allow_binary）".into(),
            ));
        }
        if line.starts_with("new file mode 120000")
            || line.starts_with("old mode 120000")
            || line.starts_with("new mode 120000")
            || line.starts_with("deleted file mode 120000")
        {
            return Err(Error::Config(
                "安全策略禁止 Patch 创建或修改符号链接 (mode 120000)".into(),
            ));
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let (a_rel, b_rel) = parse_diff_git_header(rest)
                .ok_or_else(|| Error::Config(format!("无效 diff 头：{line}")))?;
            assert_safe_rel_path(a_rel)?;
            assert_safe_rel_path(b_rel)?;
        } else if let Some(p) = line.strip_prefix("--- ") {
            let cleaned = strip_header_path(p, "a/");
            if cleaned != "/dev/null" {
                assert_safe_rel_path(cleaned)?;
            }
        } else if let Some(p) = line.strip_prefix("+++ ") {
            let cleaned = strip_header_path(p, "b/");
            if cleaned != "/dev/null" {
                assert_safe_rel_path(cleaned)?;
            }
        } else if let Some(p) = line.strip_prefix("rename from ") {
            assert_safe_rel_path(unquote_header_path(p.trim()))?;
        } else if let Some(p) = line.strip_prefix("rename to ") {
            assert_safe_rel_path(unquote_header_path(p.trim()))?;
        }
    }

    Ok(text.to_string())
}

fn parse_diff_git_header(rest: &str) -> Option<(&str, &str)> {
    // 常见形式：a/<path> b/<path> 或 "a/<path>" "b/<path>"（支持含空格文件名）
    if let Some(after_a) = rest.strip_prefix("a/")
        && let Some(idx) = after_a.rfind(" b/")
    {
        return Some((&after_a[..idx], &after_a[idx + 3..]));
    }
    if let Some(after_a) = rest.strip_prefix("\"a/")
        && let Some(idx) = after_a.rfind("\" \"b/")
    {
        let a = &after_a[..idx];
        let b = after_a[idx + 5..].strip_suffix('"')?;
        return Some((a, b));
    }
    let mut parts = rest.split_whitespace();
    let a = parts.next()?;
    let b = parts.next()?;
    Some((strip_header_path(a, "a/"), strip_header_path(b, "b/")))
}

fn strip_header_path<'a>(raw: &'a str, prefix: &str) -> &'a str {
    let trimmed = raw.trim().split('\t').next().unwrap_or("").trim();
    let unquoted = unquote_header_path(trimmed);
    unquoted.strip_prefix(prefix).unwrap_or(unquoted)
}

fn unquote_header_path(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(s)
}

fn combine_git_stats(name_status_z: &[u8], numstat_z: &[u8]) -> Result<Vec<FileChangeStat>> {
    let mut numstat_map: BTreeMap<String, (bool, Option<usize>, Option<usize>)> = BTreeMap::new();
    let ns_tokens: Vec<&[u8]> = numstat_z.split(|&b| b == 0).collect();
    let mut i = 0;
    while i < ns_tokens.len() {
        let token = ns_tokens[i];
        if token.is_empty() {
            i += 1;
            continue;
        }
        let s = String::from_utf8_lossy(token);
        let mut fields = s.splitn(3, '\t');
        let ins_str = fields.next().unwrap_or("");
        let del_str = fields.next().unwrap_or("");
        let path_part = fields.next().unwrap_or("");

        let is_binary = ins_str == "-" || del_str == "-";
        let ins = if is_binary {
            None
        } else {
            ins_str.parse::<usize>().ok()
        };
        let del = if is_binary {
            None
        } else {
            del_str.parse::<usize>().ok()
        };

        let target_path = if path_part.is_empty() {
            // `-z` 模式下重命名行格式："<ins>\t<del>\t\0<old_path>\0<new_path>\0"
            if i + 2 < ns_tokens.len() {
                let new_p = String::from_utf8_lossy(ns_tokens[i + 2]).into_owned();
                i += 3;
                new_p
            } else {
                i += 1;
                continue;
            }
        } else {
            i += 1;
            path_part.to_string()
        };
        numstat_map.insert(target_path, (is_binary, ins, del));
    }

    let mut stats = Vec::new();
    let st_tokens: Vec<&[u8]> = name_status_z.split(|&b| b == 0).collect();
    let mut j = 0;
    while j < st_tokens.len() {
        let status_bytes = st_tokens[j];
        if status_bytes.is_empty() {
            j += 1;
            continue;
        }
        let status = String::from_utf8_lossy(status_bytes);
        let code = status.chars().next().unwrap_or('M');
        let (kind, old_path, path) = match code {
            'R' | 'C' => {
                if j + 2 >= st_tokens.len() {
                    break;
                }
                let old_p = String::from_utf8_lossy(st_tokens[j + 1]).into_owned();
                let new_p = String::from_utf8_lossy(st_tokens[j + 2]).into_owned();
                j += 3;
                let k = if code == 'R' {
                    FileChangeKind::Renamed
                } else {
                    FileChangeKind::Added
                };
                (k, Some(old_p), new_p)
            }
            _ => {
                if j + 1 >= st_tokens.len() {
                    break;
                }
                let p = String::from_utf8_lossy(st_tokens[j + 1]).into_owned();
                j += 2;
                let k = match code {
                    'A' => FileChangeKind::Added,
                    'D' => FileChangeKind::Deleted,
                    'T' => FileChangeKind::TypeChanged,
                    _ => FileChangeKind::Modified,
                };
                (k, None, p)
            }
        };

        let (is_binary, insertions, deletions) =
            numstat_map.get(&path).copied().unwrap_or((false, None, None));
        stats.push(FileChangeStat {
            path,
            old_path,
            kind,
            is_binary,
            insertions,
            deletions,
        });
    }

    Ok(stats)
}

pub fn assert_safe_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.starts_with('/') || rel.starts_with('\\') {
        return Err(Error::Config(format!(
            "非法 Patch 路径（绝对路径或空）：{rel}"
        )));
    }
    if rel.contains('\0') || rel.contains('\\') {
        return Err(Error::Config(format!("非法 Patch 路径字符：{rel}")));
    }
    if rel.len() >= 2 && rel.as_bytes()[1] == b':' {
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

fn run_git_checked(cwd: Option<&Path>, args: &[&str]) -> Result<String> {
    let bytes = run_git_bytes(cwd, args)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn run_git_bytes(cwd: Option<&Path>, args: &[&str]) -> Result<Vec<u8>> {
    let out = hardened_git_command(cwd).args(args).output()?;
    if !out.status.success() {
        return Err(Error::Git {
            cmd: format!("git {}", args.join(" ")),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_case_dir(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp")
            .join(format!("patch-guard-{name}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn init_sample_repo(dir: &Path) -> String {
        run_git_checked(Some(dir), &["init", "-b", "master"]).unwrap();
        run_git_checked(Some(dir), &["config", "user.name", "tester"]).unwrap();
        run_git_checked(Some(dir), &["config", "user.email", "t@local"]).unwrap();
        fs::write(dir.join(".gitignore"), "target/\n*.tmp\n").unwrap();
        fs::write(dir.join("hello.txt"), "line1\nline2\nline3\n").unwrap();
        fs::write(dir.join("obsolete.txt"), "remove me\n").unwrap();
        run_git_checked(Some(dir), &["add", "-A"]).unwrap();
        run_git_checked(Some(dir), &["commit", "-m", "init"]).unwrap();
        run_git_checked(Some(dir), &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string()
    }

    #[test]
    fn 原生git提取遵守gitignore并输出分类统计且可干净apply() {
        let root = test_case_dir("native-git");
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        let base_sha = init_sample_repo(&work);

        // 模拟 cargo test 在 target/ 产出二进制文件（必须被 .gitignore 忽略）
        fs::create_dir_all(work.join("target")).unwrap();
        fs::write(work.join("target").join("app.bin"), b"\x00\x01\x02\xff").unwrap();

        // 合法改动：修改、新增、删除
        fs::write(work.join("hello.txt"), "line1\nline2-fixed\nline3\n").unwrap();
        fs::write(work.join("added file.txt"), "brand new\n").unwrap();
        fs::remove_file(work.join("obsolete.txt")).unwrap();

        // 轮次检查点提交
        let cp = commit_round_checkpoint(&work, 1).unwrap();
        assert!(cp.is_some());

        let extracted = extract_git_diff(&work, &base_sha, &DiffOptions::default()).unwrap();
        assert!(!extracted.has_binary);
        assert!(
            !extracted.changed_files.iter().any(|f| f.starts_with("target/")),
            "构建产物必须被 .gitignore 忽略"
        );
        assert_eq!(extracted.deleted_files().len(), 1);
        assert_eq!(extracted.deleted_files()[0].path, "obsolete.txt");
        assert!(extracted.changed_files.contains(&"added file.txt".to_string()));
        assert!(extracted.changed_files.contains(&"hello.txt".to_string()));

        // 在全新仓库校验 git apply --check / apply
        let clean = root.join("clean");
        fs::create_dir_all(&clean).unwrap();
        init_sample_repo(&clean);
        let patch_file = root.join("out.patch");
        fs::write(&patch_file, &extracted.unified_diff).unwrap();
        run_git_checked(
            Some(&clean),
            &["apply", "--check", &patch_file.to_string_lossy()],
        )
        .unwrap();
        run_git_checked(Some(&clean), &["apply", &patch_file.to_string_lossy()]).unwrap();
        assert_eq!(
            fs::read_to_string(clean.join("hello.txt")).unwrap(),
            "line1\nline2-fixed\nline3\n"
        );
        assert!(!clean.join("obsolete.txt").exists());
        assert_eq!(
            fs::read_to_string(clean.join("added file.txt")).unwrap(),
            "brand new\n"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn 二进制文件默认拦截并可在显式开启allow_binary后正常生成与应用() {
        let root = test_case_dir("binary");
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        let base_sha = init_sample_repo(&work);

        let bin_payload = vec![0x89, 0x50, 0x4E, 0x47, 0x00, 0x01, 0x02, 0xFF];
        fs::write(work.join("logo.png"), &bin_payload).unwrap();

        // 默认拒绝
        let err = extract_git_diff(&work, &base_sha, &DiffOptions::default()).unwrap_err();
        assert!(err.to_string().contains("logo.png"));

        // 显式允许
        let opts = DiffOptions {
            allow_binary: true,
            ..Default::default()
        };
        let extracted = extract_git_diff(&work, &base_sha, &opts).unwrap();
        assert!(extracted.has_binary);
        assert!(extracted.unified_diff.contains("GIT binary patch"));

        // 全新仓库可无损还原二进制文件
        let clean = root.join("clean");
        fs::create_dir_all(&clean).unwrap();
        init_sample_repo(&clean);
        let patch_file = root.join("bin.patch");
        fs::write(&patch_file, &extracted.unified_diff).unwrap();
        run_git_checked(Some(&clean), &["apply", &patch_file.to_string_lossy()]).unwrap();
        assert_eq!(fs::read(clean.join("logo.png")).unwrap(), bin_payload);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn 安全校验拦截篡改与危险路径和非法ref() {
        let good = "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,1 +1,1 @@\n-a\n+b\n";
        let sha = hex::encode(Sha256::digest(good.as_bytes()));
        assert!(validate_patch_safety(good.as_bytes(), &sha, false).is_ok());

        // 篡改 1 字节 -> SHA-256 拒绝
        let tampered = good.replace("+b", "+c");
        assert!(validate_patch_safety(tampered.as_bytes(), &sha, false).is_err());

        // .git/config -> 拒绝
        let evil_git = "diff --git a/.git/config b/.git/config\n--- /dev/null\n+++ b/.git/config\n@@ -0,0 +1,1 @@\n+x\n";
        let evil_git_sha = hex::encode(Sha256::digest(evil_git.as_bytes()));
        assert!(validate_patch_safety(evil_git.as_bytes(), &evil_git_sha, false).is_err());

        // 路径穿越 ../escape.txt -> 拒绝
        let evil_traverse = "diff --git a/../escape.txt b/../escape.txt\n--- /dev/null\n+++ b/../escape.txt\n@@ -0,0 +1,1 @@\n+x\n";
        let evil_trav_sha = hex::encode(Sha256::digest(evil_traverse.as_bytes()));
        assert!(validate_patch_safety(evil_traverse.as_bytes(), &evil_trav_sha, false).is_err());

        // 符号链接 mode 120000 -> 拒绝
        let evil_sym = "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1,1 @@\n+/etc/passwd\n";
        let evil_sym_sha = hex::encode(Sha256::digest(evil_sym.as_bytes()));
        assert!(validate_patch_safety(evil_sym.as_bytes(), &evil_sym_sha, false).is_err());

        // 非法分支/引用名
        assert!(validate_git_ref_name("--upload-pack=evil", "target_branch").is_err());
        assert!(validate_git_ref_name("feat..bad", "target_branch").is_err());
        assert!(validate_git_ref_name("agent/fix-123", "target_branch").is_ok());
    }
}
