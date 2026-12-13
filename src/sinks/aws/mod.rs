//! AWS sinks behind small traits, so production clients (SigV4 over HTTP) and
//! in-memory mocks are interchangeable. Nothing here talks to AWS in tests:
//! the HTTP clients are exercised against local mock servers.

pub mod cloudwatch;
pub mod s3;
pub mod sigv4;

use super::SinkError;

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum AwsError {
    #[error("{code}: {message}")]
    Service {
        code: String,
        message: String,
        retriable: bool,
    },
    #[error("transport error: {0}")]
    Transport(String),
}

impl AwsError {
    pub fn service(code: &str, message: impl Into<String>) -> Self {
        let retriable = matches!(
            code,
            "ThrottlingException"
                | "ServiceUnavailableException"
                | "InternalFailure"
                | "InternalError"
                | "SlowDown"
                | "RequestTimeout"
                | "ServiceUnavailable"
        );
        AwsError::Service {
            code: code.to_owned(),
            message: message.into(),
            retriable,
        }
    }

    pub fn code(&self) -> Option<&str> {
        match self {
            AwsError::Service { code, .. } => Some(code),
            AwsError::Transport(_) => None,
        }
    }

    pub fn is_retriable(&self) -> bool {
        match self {
            AwsError::Service { retriable, .. } => *retriable,
            AwsError::Transport(_) => true,
        }
    }
}

impl From<AwsError> for SinkError {
    fn from(e: AwsError) -> Self {
        if e.is_retriable() {
            SinkError::Retriable(e.to_string())
        } else {
            SinkError::Rejected(e.to_string())
        }
    }
}

/// Parse an AWS JSON-protocol error body: `{"__type":"ns#Code","message":"…"}`.
pub fn parse_json_error(status: u16, body: &str) -> AwsError {
    let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let code = v
        .get("__type")
        .and_then(|t| t.as_str())
        .map(|t| t.rsplit('#').next().unwrap_or(t).to_owned())
        .unwrap_or_else(|| format!("HTTP{status}"));
    let message = v
        .get("message")
        .or_else(|| v.get("Message"))
        .and_then(|m| m.as_str())
        .unwrap_or(body)
        .to_owned();
    let mut err = AwsError::service(&code, message);
    if status >= 500
        && let AwsError::Service { retriable, .. } = &mut err
    {
        *retriable = true;
    }
    err
}

/// Parse an S3 XML error body: `<Error><Code>…</Code><Message>…</Message></Error>`.
pub fn parse_xml_error(status: u16, body: &str) -> AwsError {
    fn tag<'a>(body: &'a str, name: &str) -> Option<&'a str> {
        let start = body.find(&format!("<{name}>"))? + name.len() + 2;
        let end = body[start..].find(&format!("</{name}>"))? + start;
        Some(&body[start..end])
    }
    let code = tag(body, "Code").map_or_else(|| format!("HTTP{status}"), str::to_owned);
    let mut err = AwsError::service(&code, tag(body, "Message").unwrap_or(""));
    if status >= 500
        && let AwsError::Service { retriable, .. } = &mut err
    {
        *retriable = true;
    }
    err
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_parsing_and_classification() {
        let e = parse_json_error(
            400,
            r#"{"__type":"com.amazonaws.logs#ResourceNotFoundException","message":"The specified log stream does not exist."}"#,
        );
        assert_eq!(e.code(), Some("ResourceNotFoundException"));
        assert!(!e.is_retriable());
        assert!(
            parse_json_error(
                400,
                r#"{"__type":"ThrottlingException","message":"Rate exceeded"}"#
            )
            .is_retriable()
        );
        assert!(parse_json_error(503, "").is_retriable());
        let x = parse_xml_error(
            503,
            "<Error><Code>SlowDown</Code><Message>Reduce your request rate.</Message></Error>",
        );
        assert_eq!(x.code(), Some("SlowDown"));
        assert!(x.is_retriable());
        assert!(matches!(
            SinkError::from(parse_xml_error(
                403,
                "<Error><Code>AccessDenied</Code></Error>"
            )),
            SinkError::Rejected(_)
        ));
    }
}
