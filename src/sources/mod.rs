//! Sources produce [`LogEvent`]s into the pipeline's bounded input channel.
//!
//! A full channel blocks the source (backpressure all the way to the file
//! reader); cancellation of the shutdown token stops reading, after which file
//! sources keep processing acknowledgements to write a final checkpoint.

pub mod checkpoint;
pub mod file;
pub mod generator;
pub mod kubernetes;
pub mod stdin;

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde::Deserialize;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::event::LogEvent;
use crate::metrics::Metrics;

/// Everything a running source needs.
pub struct SourceContext {
    pub id: String,
    pub out: mpsc::Sender<LogEvent>,
    pub shutdown: CancellationToken,
    pub data_dir: PathBuf,
    pub metrics: Arc<Metrics>,
    /// How long to wait for in-flight acknowledgements after shutdown.
    pub drain_timeout: std::time::Duration,
}

#[async_trait]
pub trait Source: Send {
    /// Run until the input is exhausted (stdin EOF) or shutdown is requested.
    async fn run(self: Box<Self>, ctx: SourceContext) -> anyhow::Result<()>;
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SourceConfig {
    File(file::FileSourceConfig),
    Kubernetes(kubernetes::KubernetesSourceConfig),
    Stdin(stdin::StdinSourceConfig),
    Generator(generator::GeneratorSourceConfig),
}

impl SourceConfig {
    pub fn id(&self) -> Option<&str> {
        match self {
            SourceConfig::File(c) => c.id.as_deref(),
            SourceConfig::Kubernetes(c) => c.file.id.as_deref(),
            SourceConfig::Stdin(c) => c.id.as_deref(),
            SourceConfig::Generator(c) => c.id.as_deref(),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            SourceConfig::File(_) => "file",
            SourceConfig::Kubernetes(_) => "kubernetes",
            SourceConfig::Stdin(_) => "stdin",
            SourceConfig::Generator(_) => "generator",
        }
    }

    pub fn build(&self) -> anyhow::Result<Box<dyn Source>> {
        Ok(match self {
            SourceConfig::File(c) => {
                Box::new(file::FileSource::new(c.clone(), file::plain_decoder()))
            }
            SourceConfig::Kubernetes(c) => Box::new(kubernetes::build(c.clone())),
            SourceConfig::Stdin(c) => Box::new(stdin::StdinSource::new(c.clone())),
            SourceConfig::Generator(c) => Box::new(generator::GeneratorSource::new(c.clone())),
        })
    }
}
