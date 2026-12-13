//! Volume reduction: the part of logpipe that makes logs cheaper without
//! losing signal.

pub mod drain;
pub mod masking;

pub use drain::{Drain, DrainConfig};
