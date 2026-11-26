use std::fmt;

use rpi_telemetry::{SpanErrorDetail, SpanFailure};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelsErrorCode {
    Auth,
    OAuth,
    Provider,
    ModelSource,
    Stream,
    Aborted,
}

impl ModelsErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::OAuth => "oauth",
            Self::Provider => "provider",
            Self::ModelSource => "model_source",
            Self::Stream => "stream",
            Self::Aborted => "aborted",
        }
    }
}

impl fmt::Display for ModelsErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelsError {
    pub code: ModelsErrorCode,
    pub message: String,
}

impl ModelsError {
    pub fn new(code: ModelsErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn with_cause(code: ModelsErrorCode, message: impl Into<String>, cause: &str) -> Self {
        let base = message.into();
        let trimmed = cause.trim();
        let full = if trimmed.is_empty() || base.contains(trimmed) {
            base
        } else {
            format!("{base}: {trimmed}")
        };
        Self {
            code,
            message: full,
        }
    }
}

impl fmt::Display for ModelsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ModelsError {}

impl SpanFailure for ModelsError {
    fn span_error_detail(&self) -> Option<SpanErrorDetail> {
        Some(SpanErrorDetail {
            name: "ModelsError".to_owned(),
            message: self.message.clone(),
        })
    }
}
