//! OAuth discovery documents (D1–D3): the RFC 9728/8414 metadata rendered
//! from the scope catalogue in `policy::scopes`. Distinct from
//! `auth::oauth`, which holds the bearer-token verifier and middleware — this
//! module has no knowledge of requests or tokens, only of `Config`.

pub(crate) mod metadata;
pub(crate) mod proxy;
