//! Volume reduction: the part of logpipe that makes logs cheaper without
//! losing signal.

pub mod drain;
pub mod engine;
pub mod masking;
pub mod policy;
pub mod stacktrace;

pub use drain::{Drain, DrainConfig};
pub use engine::{
    AnomalyRecord, EngineStats, ErrorSpamConfig, ReduceConfig, ReductionEngine, TemplateReport,
    TimeSource,
};
pub use policy::{Action, Policy};
