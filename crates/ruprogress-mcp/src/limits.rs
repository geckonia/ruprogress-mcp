//! Size limits shared by the tools and the transports.
//!
//! This module imports nothing from the rest of the crate, so any layer can
//! depend on it.

/// `upload_file`'s own per-file cap for the `file_path` source: independent
/// of `ATTACHMENT_MAX_DOWNLOAD_BYTES`, which bounds the opposite direction
/// (Redmine → local disk). Matches the tool contract's documented 50 MiB
/// limit; not configurable, since it is a fixed property
/// of this server's `upload_file` implementation, not a deployment choice.
pub const UPLOAD_FILE_MAX_BYTES: u64 = 50 * 1024 * 1024;

/// Caps how many decoded/read bytes one `create_redmine_issue`/
/// `update_redmine_issue` call may retain across all of `uploads[]`
/// (`content_base64` and `file_path` items alike) before the first
/// `mint_upload_token`. Without this, the existing 10-item cap alone still
/// let one call buffer up to 10 × [`UPLOAD_FILE_MAX_BYTES`] ≈ 500 MiB of
/// decoded bytes; this bounds the same call to ≈ 100 MiB.
pub const ISSUE_UPLOADS_MAX_TOTAL_BYTES: u64 = 100 * 1024 * 1024;

/// Room reserved in a JSON-RPC request for everything around a base64
/// payload: the envelope, the tool arguments, and JSON string escaping.
pub const JSON_RPC_ENVELOPE_BYTES: u64 = 1024 * 1024;

/// Length of the padded base64 encoding of `raw` bytes.
#[must_use]
pub const fn base64_encoded_len(raw: u64) -> u64 {
    raw.div_ceil(3).saturating_mul(4)
}

/// Largest `REDMINE_MCP_MAX_REQUEST_BODY_BYTES` the HTTP transport accepts:
/// enough for one file of [`UPLOAD_FILE_MAX_BYTES`] sent inline as base64.
pub const MAX_HTTP_REQUEST_BODY_BYTES: usize = 68 * 1024 * 1024;

const _: () = assert!(
    MAX_HTTP_REQUEST_BODY_BYTES as u64
        >= base64_encoded_len(UPLOAD_FILE_MAX_BYTES) + JSON_RPC_ENVELOPE_BYTES,
    "MAX_HTTP_REQUEST_BODY_BYTES must fit a per-file upload as base64 plus JSON overhead"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encoded_len_rounds_up_to_whole_quads() {
        assert_eq!(base64_encoded_len(0), 0);
        assert_eq!(base64_encoded_len(1), 4);
        assert_eq!(base64_encoded_len(3), 4);
        assert_eq!(base64_encoded_len(4), 8);
        assert_eq!(base64_encoded_len(UPLOAD_FILE_MAX_BYTES), 69_905_068);
    }
}
