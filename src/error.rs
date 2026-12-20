use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

/// 全流程统一错误类型。
#[derive(Debug, Error)]
pub enum Error {
    #[error("配置错误：{0}")]
    Config(String),

    #[error("git 命令失败：{cmd}\n{stderr}")]
    Git { cmd: String, stderr: String },

    #[error("I/O 错误：{0}")]
    Io(#[from] std::io::Error),

    #[error("JSON 序列化错误：{0}")]
    Json(#[from] serde_json::Error),

    #[error("{0}")]
    Other(String),
}
