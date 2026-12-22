//! Pure, I/O-free vocabularies that `config` parses environment variables
//! into and that higher layers share: size limits, the log format, the
//! redirect-URI pattern grammar, the hostname grammar and the OAuth
//! scope catalogue.
//!
//! Nothing in this module tree imports from the rest of the crate.
//! `tests/module_layering.rs` enforces this; see ADR 0010.

pub(crate) mod host;
pub mod limits;
pub mod log_format;
pub mod redirect;
pub(crate) mod scopes;
