//! Shared HTTP plumbing for push-based sinks.

use std::collections::BTreeMap;
use std::time::Duration;

use reqwest::StatusCode;

use super::SinkError;

pub fn client(timeout: Duration) -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(timeout)
        .user_agent(concat!("logpipe/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

/// Map an HTTP status to the retry contract: 408/429/5xx retry, other 4xx reject.
pub fn classify(status: StatusCode, body: &str) -> Result<(), SinkError> {
    if status.is_success() {
        return Ok(());
    }
    let msg = format!("HTTP {status}: {}", crate::util::truncate_utf8(body, 512));
    if status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
        || status.is_server_error()
    {
        Err(SinkError::Retriable(msg))
    } else {
        Err(SinkError::Rejected(msg))
    }
}

/// POST a body and classify the response.
pub async fn post(
    client: &reqwest::Client,
    url: &str,
    content_type: &str,
    headers: &BTreeMap<String, String>,
    body: Vec<u8>,
) -> Result<(), SinkError> {
    let mut req = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, content_type)
        .body(body);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| SinkError::Retriable(format!("request failed: {e}")))?;
    let status = resp.status();
    let text = if status.is_success() {
        String::new()
    } else {
        resp.text().await.unwrap_or_default()
    };
    classify(status, &text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_classification() {
        assert!(classify(StatusCode::NO_CONTENT, "").is_ok());
        assert!(matches!(
            classify(StatusCode::TOO_MANY_REQUESTS, ""),
            Err(SinkError::Retriable(_))
        ));
        assert!(matches!(
            classify(StatusCode::BAD_GATEWAY, ""),
            Err(SinkError::Retriable(_))
        ));
        assert!(
            matches!(classify(StatusCode::BAD_REQUEST, "entry too far behind"), Err(SinkError::Rejected(m)) if m.contains("too far"))
        );
    }
}
