//! Amazon S3 archive sink: batches become gzip-compressed NDJSON objects under
//! a time-partitioned prefix (Athena/Glue friendly, e.g.
//! `logs/year=2026/month=12/day=10/hour=09/…ndjson.gz`).

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use chrono::format::{Item, StrftimeItems};
use flate2::Compression;
use flate2::write::GzEncoder;
use reqwest::Url;
use serde::Deserialize;

use super::AwsError;
use super::sigv4::{self, Credentials, SigningRequest};
use crate::event::LogEvent;
use crate::sinks::{Sink, SinkError, json_line};
use crate::util::Rng;

#[async_trait]
pub trait ObjectStore: Send + Sync {
    async fn put_object(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
        content_encoding: Option<&str>,
    ) -> Result<(), AwsError>;
}

/// In-memory object store for tests.
#[derive(Default, Clone)]
pub struct MockObjectStore {
    pub objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

#[async_trait]
impl ObjectStore for MockObjectStore {
    async fn put_object(
        &self,
        key: &str,
        body: Vec<u8>,
        _: &str,
        _: Option<&str>,
    ) -> Result<(), AwsError> {
        self.objects.lock().unwrap().insert(key.to_owned(), body);
        Ok(())
    }
}

/// S3 `PutObject` over HTTPS with SigV4 (works with MinIO/LocalStack too).
pub struct HttpS3 {
    client: reqwest::Client,
    bucket: String,
    region: String,
    endpoint: Option<String>,
    creds: Credentials,
}

impl HttpS3 {
    pub fn new(
        bucket: String,
        region: String,
        endpoint: Option<String>,
        creds: Credentials,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            client: crate::sinks::http::client(timeout)?,
            bucket,
            region,
            endpoint,
            creds,
        })
    }

    /// Path-style with a custom endpoint, virtual-hosted style on AWS.
    fn object_url(&self, key: &str) -> Result<Url, AwsError> {
        let path = sigv4::uri_encode(key, false);
        let s = match &self.endpoint {
            Some(e) => format!("{}/{}/{path}", e.trim_end_matches('/'), self.bucket),
            None => format!(
                "https://{}.s3.{}.amazonaws.com/{path}",
                self.bucket, self.region
            ),
        };
        Url::parse(&s).map_err(|e| AwsError::Transport(e.to_string()))
    }
}

#[async_trait]
impl ObjectStore for HttpS3 {
    async fn put_object(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
        content_encoding: Option<&str>,
    ) -> Result<(), AwsError> {
        let url = self.object_url(key)?;
        let payload_hash = sigv4::sha256_hex(&body);
        let mut headers = vec![
            ("content-type".to_owned(), content_type.to_owned()),
            ("x-amz-content-sha256".to_owned(), payload_hash.clone()),
        ];
        if let Some(enc) = content_encoding {
            headers.push(("content-encoding".to_owned(), enc.to_owned()));
        }
        let signed = sigv4::sign(
            &SigningRequest {
                method: "PUT",
                url: &url,
                headers: &headers,
                payload_sha256: &payload_hash,
                region: &self.region,
                service: "s3",
                time: Utc::now(),
            },
            &self.creds,
        );
        let mut req = self.client.put(url).body(body);
        for (k, v) in headers.iter().chain(signed.iter()) {
            req = req.header(k, v);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AwsError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(());
        }
        let text = resp.text().await.unwrap_or_default();
        Err(super::parse_xml_error(status, &text))
    }
}

fn default_prefix() -> String {
    "logs/year=%Y/month=%m/day=%d/hour=%H/".into()
}
fn default_timeout() -> Duration {
    Duration::from_secs(30)
}

#[derive(Debug, Clone, Deserialize)]
pub struct S3Config {
    pub bucket: String,
    pub region: String,
    /// strftime pattern, rendered with the batch's first event time (UTC).
    #[serde(default = "default_prefix")]
    pub key_prefix: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default = "default_timeout", with = "humantime_serde")]
    pub timeout: Duration,
}

pub struct S3Sink {
    store: Arc<dyn ObjectStore>,
    prefix: String,
    rng: Rng,
}

impl S3Sink {
    pub fn new(store: Arc<dyn ObjectStore>, key_prefix: &str) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !StrftimeItems::new(key_prefix).any(|i| matches!(i, Item::Error)),
            "s3 sink: invalid strftime pattern in key_prefix `{key_prefix}`"
        );
        let seed = Utc::now().timestamp_nanos_opt().unwrap_or_default() as u64;
        Ok(Self {
            store,
            prefix: key_prefix.to_owned(),
            rng: Rng::new(seed ^ u64::from(std::process::id())),
        })
    }

    pub fn from_config(cfg: S3Config) -> anyhow::Result<Self> {
        let creds = Credentials::from_env().ok_or_else(|| {
            anyhow::anyhow!("s3 sink: AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY not set")
        })?;
        let store = HttpS3::new(cfg.bucket, cfg.region, cfg.endpoint, creds, cfg.timeout)?;
        Self::new(Arc::new(store), &cfg.key_prefix)
    }

    pub fn object_key(&mut self, batch: &[LogEvent]) -> String {
        let ts = batch.first().map_or_else(Utc::now, |e| e.timestamp);
        format!(
            "{}{}-{}.ndjson.gz",
            ts.format(&self.prefix),
            ts.timestamp_millis(),
            self.rng.hex(12)
        )
    }
}

/// Gzip-compressed NDJSON body.
pub fn encode_gzip_ndjson(batch: &[LogEvent]) -> std::io::Result<Vec<u8>> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    for ev in batch {
        gz.write_all(json_line(ev).as_bytes())?;
        gz.write_all(b"\n")?;
    }
    gz.finish()
}

#[async_trait]
impl Sink for S3Sink {
    async fn send(&mut self, batch: &[LogEvent]) -> Result<(), SinkError> {
        let body = encode_gzip_ndjson(batch).map_err(|e| SinkError::Retriable(e.to_string()))?;
        let key = self.object_key(batch);
        self.store
            .put_object(&key, body, "application/x-ndjson", Some("gzip"))
            .await
            .map_err(SinkError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sinks::testing;
    use flate2::read::GzDecoder;
    use std::io::Read;

    fn gunzip(b: &[u8]) -> String {
        let mut s = String::new();
        GzDecoder::new(b).read_to_string(&mut s).unwrap();
        s
    }

    fn batch() -> Vec<LogEvent> {
        let t = chrono::DateTime::parse_from_rfc3339("2026-12-10T09:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        (0..100)
            .map(|i| LogEvent::new(format!("event {i}")).with_timestamp(t))
            .collect()
    }

    #[tokio::test]
    async fn writes_partitioned_gzip_objects() {
        let store = MockObjectStore::default();
        let mut sink = S3Sink::new(Arc::new(store.clone()), &default_prefix()).unwrap();
        sink.send(&batch()).await.unwrap();
        let objects = store.objects.lock().unwrap();
        let (key, body) = objects.iter().next().unwrap();
        assert!(
            key.starts_with("logs/year=2026/month=12/day=10/hour=09/"),
            "{key}"
        );
        assert!(key.ends_with(".ndjson.gz"));
        let text = gunzip(body);
        assert_eq!(text.lines().count(), 100);
        assert!(body.len() < text.len(), "compressed");
    }

    #[test]
    fn rejects_bad_prefix() {
        assert!(S3Sink::new(Arc::new(MockObjectStore::default()), "logs/%Q/").is_err());
    }

    #[tokio::test]
    async fn http_put_object_is_signed_and_errors_classified() {
        let (url, mock) = testing::serve(
            vec![(
                503,
                "<Error><Code>SlowDown</Code><Message>Reduce your request rate.</Message></Error>",
            )],
            (200, ""),
        )
        .await;
        let creds = Credentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: "secret".into(),
            session_token: None,
        };
        let store = HttpS3::new(
            "archive".into(),
            "eu-west-1".into(),
            Some(url),
            creds,
            default_timeout(),
        )
        .unwrap();
        let mut sink = S3Sink::new(Arc::new(store), &default_prefix()).unwrap();
        assert!(
            matches!(sink.send(&batch()).await, Err(SinkError::Retriable(m)) if m.contains("SlowDown"))
        );
        sink.send(&batch()).await.unwrap();
        let reqs = mock.requests();
        let r = &reqs[1];
        assert!(
            r.path.starts_with("/archive/logs/year%3D2026/"),
            "{}",
            r.path
        );
        assert_eq!(r.headers["content-encoding"], "gzip");
        assert_eq!(
            r.headers["x-amz-content-sha256"],
            sigv4::sha256_hex(&r.body).as_str()
        );
        let auth = r.headers["authorization"].to_str().unwrap();
        assert!(auth.contains("/eu-west-1/s3/aws4_request"));
        assert!(auth.contains(
            "SignedHeaders=content-encoding;content-type;host;x-amz-content-sha256;x-amz-date"
        ));
        assert_eq!(gunzip(&r.body).lines().count(), 100);
    }
}
