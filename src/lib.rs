//! logpipe — a lightweight log shipping agent that cuts log volume at the source.
//!
//! ```text
//! sources ─► transforms ─► reduction (Drain + policy) ─► sinks
//! ```
//!
//! See the README for the architecture and the scenario catalog it is tested against.

pub mod event;
pub mod pipeline;
pub mod reduce;
pub mod transforms;
pub mod util;
