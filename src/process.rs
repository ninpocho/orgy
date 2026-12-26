//! 跨平台子进程收容与输出采集：
//!
//! 1. `Job`：Windows 使用 Job Object（kill-on-close），Unix 使用独立进程组
//!    （`process_group(0)` + `killpg(SIGKILL)`），确保超时、外部取消或父进程退出时
//!    整棵子进程树被连根清理；
//! 2. `run_captured` / `run_captured_with_options`：stdin 注入与关闭 +
//!    stdout/stderr 独立双线程并发排空 + 可选实时行级流回调 + 超时与取消信号响应。

use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::runtime::OutputLineCallback;

/// 单个通道（stdout 或 stderr）的落盘上限；超出后停止写盘但继续排空管道，防止子进程阻塞。
const LOG_LIMIT_BYTES: u64 = 64 * 1024 * 1024;
const READ_CHUNK: usize = 8 * 1024;
const MAX_CALLBACK_LINE_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub struct RunOutcome {
    /// 正常退出时的退出码；被超时/取消强杀或异常终止时为 `None`。
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub stdout_path: PathBuf,
    pub stderr_path: PathBuf,
}

#[derive(Default, Clone)]
pub struct CaptureOptions {
    pub cancel: Option<Arc<AtomicBool>>,
    pub on_stdout_line: Option<OutputLineCallback>,
    pub on_stderr_line: Option<OutputLineCallback>,
}

/// Windows 作业对象。`Drop` 时关闭句柄，进而触发 kill-on-close。
#[cfg(windows)]
pub struct Job {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for Job {}

#[cfg(windows)]
impl Job {
    pub fn new() -> Result<Self> {
        use std::mem::size_of;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };

        // SAFETY: 传入空属性与空名字，返回的句柄由本结构体独占并负责关闭。
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(Error::Other(format!(
                "CreateJobObjectW 失败：{}",
                std::io::Error::last_os_error()
            )));
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: info 为已初始化的结构体，长度与实际类型一致。
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
            return Err(Error::Other(format!(
                "SetInformationJobObject(KILL_ON_JOB_CLOSE) 失败：{err}"
            )));
        }

        Ok(Self { handle })
    }

    /// 在 `spawn()` 前对 `Command` 应用平台隔离属性（Windows 无需额外设置）。
    pub fn prepare_command(&self, _cmd: &mut Command) {}

    /// 把已创建的子进程放入作业。
    pub fn assign(&self, child: &Child) -> Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

        // SAFETY: child 尚未退出，句柄在本调用期间有效；作业句柄由 self 持有。
        let ok = unsafe {
            AssignProcessToJobObject(
                self.handle,
                child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE,
            )
        };
        if ok == 0 {
            return Err(Error::Other(format!(
                "AssignProcessToJobObject 失败：{}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    /// 终止作业内全部进程。
    pub fn terminate(&self, exit_code: u32) -> Result<()> {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        // SAFETY: 句柄由 self 持有且未被关闭。
        let ok = unsafe { TerminateJobObject(self.handle, exit_code) };
        if ok == 0 {
            return Err(Error::Other(format!(
                "TerminateJobObject 失败：{}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: 句柄只在此处关闭一次；关闭即触发 kill-on-close。
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.handle) };
    }
}

#[cfg(unix)]
pub struct Job {
    pgid: std::sync::atomic::AtomicI32,
}

#[cfg(unix)]
impl Job {
    pub fn new() -> Result<Self> {
        Ok(Self {
            pgid: std::sync::atomic::AtomicI32::new(0),
        })
    }

    /// 把子进程放入独立进程组（pgid = 子进程 pid），确保强杀时连同所有孙进程一并回收。
    pub fn prepare_command(&self, cmd: &mut Command) {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    pub fn assign(&self, child: &Child) -> Result<()> {
        let pid = i32::try_from(child.id())
            .map_err(|_| Error::Other(format!("子进程 PID 超出 i32 范围: {}", child.id())))?;
        self.pgid.store(pid, Ordering::SeqCst);
        Ok(())
    }

    pub fn terminate(&self, _exit_code: u32) -> Result<()> {
        let pgid = self.pgid.load(Ordering::SeqCst);
        if pgid > 0 {
            // SAFETY: pgid 是当前 Job 创建的独立进程组 ID；ESRCH 表示进程组已退出。
            let rc = unsafe { libc::killpg(pgid, libc::SIGKILL) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ESRCH) {
                    return Err(Error::Other(format!(
                        "killpg({pgid}, SIGKILL) 失败：{err}"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for Job {
    fn drop(&mut self) {
        let _ = self.terminate(1);
    }
}

/// 启动子进程、注入 stdin、独立并发排空 stdout/stderr、按超时回收整棵进程树。
pub fn run_captured(
    cmd: Command,
    job: &Job,
    log_prefix: &Path,
    timeout: Duration,
    stdin_data: &[u8],
) -> Result<RunOutcome> {
    run_captured_with_options(
        cmd,
        job,
        log_prefix,
        timeout,
        stdin_data,
        &CaptureOptions::default(),
    )
}

/// 支持外部取消与实时行级流式回调的受控进程树执行。
///
/// `log_prefix` 对应的落盘文件为 `<log_prefix>.stdout.log` 与 `<log_prefix>.stderr.log`。
pub fn run_captured_with_options(
    mut cmd: Command,
    job: &Job,
    log_prefix: &Path,
    timeout: Duration,
    stdin_data: &[u8],
    options: &CaptureOptions,
) -> Result<RunOutcome> {
    if let Some(parent) = log_prefix.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let stdout_path = append_suffix(log_prefix, ".stdout.log");
    let stderr_path = append_suffix(log_prefix, ".stderr.log");

    job.prepare_command(&mut cmd);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Err(err) = job.assign(&child) {
        // 极短命子进程可能在 spawn 后瞬间退出导致 Windows AssignProcessToJobObject 失败；
        // 若子进程已退出则继续收集输出，否则向上报错并杀掉进程。
        if child.try_wait().ok().flatten().is_none() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    }

    let stdin = child.stdin.take();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::Other("未能取得子进程 stdout".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| Error::Other("未能取得子进程 stderr".into()))?;

    let out_file = File::create(&stdout_path)?;
    let err_file = File::create(&stderr_path)?;

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let mut cancelled = false;

    std::thread::scope(|scope| {
        if let Some(mut pipe) = stdin {
            scope.spawn(move || {
                if !stdin_data.is_empty() {
                    let _ = pipe.write_all(stdin_data);
                    let _ = pipe.flush();
                }
                // drop pipe -> 立即关闭 stdin EOF，触发依赖 EOF 结束的 CLI（dsh / agy stream-json）
            });
        }

        let on_out = options.on_stdout_line.clone();
        let on_err = options.on_stderr_line.clone();
        scope.spawn(move || drain_stream(stdout, out_file, on_out.as_ref()));
        scope.spawn(move || drain_stream(stderr, err_file, on_err.as_ref()));

        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if options
                        .cancel
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::Relaxed))
                    {
                        let _ = job.terminate(1);
                        let _ = child.wait();
                        cancelled = true;
                        break;
                    }
                    if Instant::now() >= deadline {
                        let _ = job.terminate(1);
                        let _ = child.wait();
                        timed_out = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    let _ = job.terminate(1);
                    let _ = child.wait();
                    eprintln!("等待子进程失败：{e}");
                    break;
                }
            }
        }
    });

    let exit_code = if timed_out || cancelled {
        None
    } else {
        Some(
            child
                .try_wait()
                .ok()
                .flatten()
                .and_then(|s| s.code())
                .unwrap_or(-1),
        )
    };

    Ok(RunOutcome {
        exit_code,
        timed_out,
        cancelled,
        stdout_path,
        stderr_path,
    })
}

fn append_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut s = base.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// 持续读取单一管道直到 EOF，写入独立日志文件并按行触发可选回调。
fn drain_stream(mut reader: impl Read, file: File, on_line: Option<&OutputLineCallback>) {
    let mut writer = BufWriter::new(file);
    let mut buf = [0u8; READ_CHUNK];
    let mut line_buf: Vec<u8> = Vec::new();
    let mut written: u64 = 0;

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                if written < LOG_LIMIT_BYTES {
                    if writer.write_all(chunk).is_ok() {
                        written += n as u64;
                    } else {
                        written = LOG_LIMIT_BYTES;
                    }
                }
                if let Some(cb) = on_line {
                    emit_lines(chunk, &mut line_buf, cb);
                }
            }
            Err(_) => break,
        }
    }

    if let Some(cb) = on_line
        && !line_buf.is_empty()
    {
        let line = String::from_utf8_lossy(&line_buf);
        cb(line.trim_end_matches('\r'));
    }
    let _ = writer.flush();
}

fn emit_lines(chunk: &[u8], pending: &mut Vec<u8>, cb: &OutputLineCallback) {
    for &b in chunk {
        if b == b'\n' {
            let line = String::from_utf8_lossy(pending);
            cb(line.trim_end_matches('\r'));
            pending.clear();
        } else if pending.len() < MAX_CALLBACK_LINE_BYTES {
            pending.push(b);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn shell_cmd(win_cmd: &str, unix_cmd: &str) -> Command {
        if cfg!(windows) {
            let mut cmd = Command::new("cmd");
            cmd.args(["/c", win_cmd]);
            cmd
        } else {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", unix_cmd]);
            cmd
        }
    }

    fn case_dir(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp")
            .join(format!("proc-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn 正常退出并独立采集stdout与stderr且触发行回调() {
        let job = Job::new().unwrap();
        let dir = case_dir("ok");
        let log = dir.join("echo");
        let seen_out = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_err = Arc::new(Mutex::new(Vec::<String>::new()));

        let out_c = Arc::clone(&seen_out);
        let err_c = Arc::clone(&seen_err);
        let opts = CaptureOptions {
            cancel: None,
            on_stdout_line: Some(Arc::new(move |line| {
                out_c.lock().unwrap().push(line.to_string());
            })),
            on_stderr_line: Some(Arc::new(move |line| {
                err_c.lock().unwrap().push(line.to_string());
            })),
        };

        let cmd = shell_cmd(
            "echo hello-stdout & echo hello-stderr 1>&2",
            "echo hello-stdout; echo hello-stderr >&2",
        );
        let outcome =
            run_captured_with_options(cmd, &job, &log, Duration::from_secs(10), b"", &opts)
                .unwrap();

        assert!(!outcome.timed_out);
        assert_eq!(outcome.exit_code, Some(0));

        let out_text = std::fs::read_to_string(&outcome.stdout_path).unwrap();
        let err_text = std::fs::read_to_string(&outcome.stderr_path).unwrap();
        assert!(out_text.contains("hello-stdout"), "stdout: {out_text}");
        assert!(!out_text.contains("hello-stderr"), "stdout 不应混入 stderr");
        assert!(err_text.contains("hello-stderr"), "stderr: {err_text}");
        assert!(
            seen_out
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("hello-stdout"))
        );
        assert!(
            seen_err
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("hello-stderr"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn 提示词经_stdin_注入() {
        let job = Job::new().unwrap();
        let dir = case_dir("stdin");
        let log = dir.join("stdin");
        let cmd = shell_cmd("more", "cat");
        let prompt = "PROMPT-LINE-1\nPROMPT-LINE-2\n";
        let outcome = run_captured(
            cmd,
            &job,
            &log,
            Duration::from_secs(10),
            prompt.as_bytes(),
        )
        .unwrap();
        assert!(!outcome.timed_out);
        let text = std::fs::read_to_string(&outcome.stdout_path).unwrap();
        assert!(
            text.contains("PROMPT-LINE-1") && text.contains("PROMPT-LINE-2"),
            "stdout 内容：{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn 非零退出码被保留() {
        let job = Job::new().unwrap();
        let dir = case_dir("exit3");
        let log = dir.join("exit3");
        let cmd = shell_cmd("exit 3", "exit 3");
        let outcome = run_captured(cmd, &job, &log, Duration::from_secs(10), b"").unwrap();
        assert!(!outcome.timed_out);
        assert_eq!(outcome.exit_code, Some(3));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn 超时会强杀整棵进程树() {
        let job = Job::new().unwrap();
        let dir = case_dir("timeout");
        let log = dir.join("timeout");
        let cmd = shell_cmd(
            "ping -n 30 127.0.0.1 > nul & ping -n 30 127.0.0.1 > nul",
            "sleep 30 & sleep 30 & wait",
        );
        let started = Instant::now();
        let outcome = run_captured(cmd, &job, &log, Duration::from_secs(1), b"").unwrap();
        assert!(outcome.timed_out, "应判定为超时");
        assert_eq!(outcome.exit_code, None);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "强杀后应立即返回，实际耗时 {:?}",
            started.elapsed()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn 外部取消信号可立即强杀运行中进程树() {
        let job = Job::new().unwrap();
        let dir = case_dir("cancel");
        let log = dir.join("cancel");
        let cmd = shell_cmd("ping -n 30 127.0.0.1 > nul", "sleep 30");
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancel);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            cancel_trigger.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let opts = CaptureOptions {
            cancel: Some(cancel),
            ..Default::default()
        };
        let outcome =
            run_captured_with_options(cmd, &job, &log, Duration::from_secs(20), b"", &opts)
                .unwrap();
        assert!(outcome.cancelled, "应判定为外部取消");
        assert!(!outcome.timed_out);
        assert_eq!(outcome.exit_code, None);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "取消后应立即返回，实际耗时 {:?}",
            started.elapsed()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
