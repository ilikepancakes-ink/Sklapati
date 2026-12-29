// SPDX-License-Identifier: GPL-3.0-only
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid DEX format at byte {offset:#x}: {message}")]
    Format { offset: usize, message: String },
    #[error("verification failed ({code}): {message}")]
    Verify { code: &'static str, message: String },
    #[error("I/O error for {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("external tool `{tool}` failed with status {status}: {stderr}")]
    Tool {
        tool: String,
        status: String,
        stderr: String,
    },
    #[error("configuration error: {0}")]
    Config(String),
}

impl Error {
    pub fn format(offset: usize, message: impl Into<String>) -> Self {
        Self::Format {
            offset,
            message: message.into(),
        }
    }

    pub fn verify(code: &'static str, message: impl Into<String>) -> Self {
        Self::Verify {
            code,
            message: message.into(),
        }
    }

    pub fn io(path: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
