//! Env-var configuration: validated, injectable, and secret-safe.
//!
//! `Config::from_map` is a pure function over an injected map rather than the
//! ambient environment, so the full validation matrix is testable without
//! touching `std::env` (which is racy under threaded tests and, as of edition
//! 2024, `unsafe` to mutate — see ADR 0002).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use redmine_client::{Credential, RedmineClientBuilder};
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use crate::policy::host::{
    canonical_ip, canonical_ip_form, is_valid_hostname, is_valid_port, raw_port,
};
use crate::policy::limits::MAX_HTTP_REQUEST_BODY_BYTES;
use crate::policy::log_format::LogFormat;

/// The injected source of configuration: everything `from_map` reads from.
pub type EnvMap = BTreeMap<String, String>;

/// Fully validated server configuration.
#[derive(Debug, Clone)]
pub struct Config {
    pub redmine: RedmineConfig,
    pub auth: AuthMode,
    pub transport: TransportConfig,
    pub read_only: bool,
    pub plugins: PluginFlags,
    /// Local attachment-store and upload settings; see [`AttachmentConfig`].
    pub attachments: AttachmentConfig,
    /// Hard cap on items in a single list tool's response
    /// (`REDMINE_MCP_MAX_RESPONSE_ITEMS`, default 200), enforced above
    /// `redmine-client`'s own byte caps.
    pub max_response_items: usize,
    /// Hard cap on a single tool response's serialized size in bytes
    /// (`REDMINE_MCP_MAX_RESPONSE_BYTES`, default 256 KiB).
    pub max_response_bytes: usize,
    /// Which JSON Schema dialect served tool `inputSchema`s use
    /// (`REDMINE_MCP_SCHEMA_DIALECT`, default `strict`).
    pub schema_dialect: SchemaDialect,
    /// `REDMINE_AUTOFILL_REQUIRED_CUSTOM_FIELDS` /
    /// `REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS`.
    pub custom_fields: CustomFieldConfig,
    /// `REDMINE_MCP_LOG_FORMAT`, default `text`. `main.rs` reads this
    /// (and `RUST_LOG`/`--log-level`) from the merged env map before
    /// `Config::from_map` runs, since tracing must be initialized
    /// first — its own startup warnings depend on that order. This
    /// field exists so the value is still validated, documented, and
    /// visible in `--print-config`.
    pub log_format: LogFormat,
}

/// Which JSON Schema dialect served `inputSchema`s use. `outputSchema` is
/// unaffected either way — see `docs/adr/0007-json-schema-format-normalization.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaDialect {
    /// The rich JSON Schema 2020-12 form rmcp/schemars produce: `$ref`/
    /// `$defs`, `anyOf` unions, and `type` arrays for nullable fields.
    Strict,
    /// A lossy OpenAPI-3.0-subset dialect for clients (Google Vertex/Gemini)
    /// whose function-calling schema validator rejects `$ref`/`$defs` and
    /// nullable `type` arrays. See `crate::tools::schema::to_portable`.
    Portable,
}

/// Redmine connection settings.
#[derive(Clone)]
pub struct RedmineConfig {
    pub url: Url,
    pub ssl_verify: bool,
    /// `REDMINE_SSL_CERT`: PEM bytes of an additional CA bundle, merged
    /// with the platform trust store. Validated at parse time.
    pub ssl_cert_pem: Option<Vec<u8>>,
    /// `REDMINE_SSL_CLIENT_CERT`: PEM bytes of a client certificate and
    /// its private key in one file, for mTLS. Validated at parse time;
    /// contains a private key, so it is never rendered by `Debug`,
    /// `--print-config`, or a log line.
    pub ssl_client_cert_pem: Option<Vec<u8>>,
    /// `REDMINE_VERSION`: declared by the operator, never detected.
    pub version: Option<RedmineVersion>,
}

impl core::fmt::Debug for RedmineConfig {
    // Manual: `ssl_client_cert_pem` holds a private key.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RedmineConfig")
            .field("url", &self.url)
            .field("ssl_verify", &self.ssl_verify)
            .field(
                "ssl_cert_pem",
                &self.ssl_cert_pem.as_ref().map(|_| "<configured>"),
            )
            .field(
                "ssl_client_cert_pem",
                &self.ssl_client_cert_pem.as_ref().map(|_| "<redacted>"),
            )
            .field("version", &self.version)
            .finish()
    }
}

impl RedmineConfig {
    /// Apply the TLS settings (`REDMINE_SSL_VERIFY`, `REDMINE_SSL_CERT`,
    /// `REDMINE_SSL_CLIENT_CERT`) to a client builder. The one place
    /// every client construction goes through, so no call site can
    /// silently drop a configured certificate.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] naming the variable whose PEM
    /// the builder rejects. Parse-time validation makes this
    /// unreachable in practice; it is still an error, never a fallback
    /// to default roots or no client identity.
    pub fn apply_tls_options(
        &self,
        builder: RedmineClientBuilder,
    ) -> Result<RedmineClientBuilder, ConfigError> {
        let mut builder = builder.danger_accept_invalid_certs(!self.ssl_verify);
        if let Some(pem) = &self.ssl_cert_pem {
            builder = builder
                .add_root_certificate_pem(pem)
                .map_err(|_| ConfigError::Invalid {
                    var: "REDMINE_SSL_CERT",
                    expected: "a path to a PEM CA certificate bundle",
                    because: "the file does not parse as a PEM certificate bundle".to_string(),
                })?;
        }
        if let Some(pem) = &self.ssl_client_cert_pem {
            builder = builder.client_identity_pem(pem).map_err(|_| {
                ConfigError::Invalid {
                    var: "REDMINE_SSL_CLIENT_CERT",
                    expected: "a path to a PEM file holding a client certificate and its private key",
                    because: "the file does not parse as a PEM client identity".to_string(),
                }
            })?;
        }
        Ok(builder)
    }
}

/// A Redmine release as `MAJOR.MINOR.PATCH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedmineVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl std::str::FromStr for RedmineVersion {
    type Err = ();

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let mut parts = raw.split('.').map(|part| {
            if part.bytes().all(|b| b.is_ascii_digit()) {
                part.parse::<u32>().map_err(|_| ())
            } else {
                Err(())
            }
        });
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(major), Some(minor), Some(patch), None) => Ok(Self {
                major: major?,
                minor: minor?,
                patch: patch?,
            }),
            _ => Err(()),
        }
    }
}

impl std::fmt::Display for RedmineVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl RedmineVersion {
    /// What to tell the operator when this version is below the oldest patch
    /// level of its series that does not leak data through endpoints this
    /// server calls; `None` at or above that level and for series newer
    /// than the table.
    #[must_use]
    pub fn advisory(self) -> Option<&'static str> {
        match (self.major, self.minor, self.patch) {
            (0..=5, ..) => {
                Some("Redmine before 6.0 is unsupported; run at least 6.0.12, 6.1.6 or 7.0.3")
            }
            (6, 0, 0..=11) => Some("upgrade to Redmine 6.0.12 or later"),
            (6, 1, 0..=5) => Some("upgrade to Redmine 6.1.6 or later"),
            (7, 0, 0..=2) => Some("upgrade to Redmine 7.0.3 or later"),
            _ => None,
        }
    }
}

/// How this server authenticates to Redmine.
#[derive(Debug, Clone)]
pub enum AuthMode {
    Legacy {
        credential: Credential,
    },
    /// Each request carries its own Redmine credential in the
    /// `X-Redmine-API-Key` header — see `auth::per_user`.
    LegacyPerUser {
        trust: ProxyTrust,
        audit_identity: bool,
    },
    /// Each request carries its own Redmine credential as an
    /// `Authorization: Bearer` token, validated by RFC 7662 introspection —
    /// see `auth::oauth`.
    OAuth(OAuthConfig),
    /// This server is itself an OAuth authorization server: MCP clients
    /// register via DCR and run authorization-code + PKCE against *this*
    /// server, which in turn runs its own authorization-code + PKCE flow
    /// against Redmine — see `oauth::proxy`.
    OAuthProxy(OAuthProxyConfig),
}

/// OAuth settings.
#[derive(Debug, Clone)]
pub struct OAuthConfig {
    /// `REDMINE_MCP_BASE_URL`: this server's own public base URL, embedded in
    /// the `WWW-Authenticate` challenge and OAuth discovery documents.
    pub base_url: Url,
    /// `REDMINE_INTROSPECT_CLIENT_ID`: confidential OAuth client id for
    /// introspection/revocation requests to Redmine.
    pub introspect_client_id: String,
    /// `REDMINE_INTROSPECT_CLIENT_SECRET`/`_FILE`.
    pub introspect_client_secret: SecretString,
    /// `REDMINE_OAUTH_TOKEN_CACHE_TTL_SECONDS`: how long a positive
    /// introspection result is cached, capped further by the token's own
    /// `exp`. `0` disables caching.
    pub token_cache_ttl: Duration,
    /// `REDMINE_OAUTH_DISCOVERY_AS`: where/how the RFC 8414
    /// authorization-server metadata document is served.
    pub discovery_as: DiscoveryAs,
    /// The `scopes_supported` both discovery documents advertise: the
    /// current mode's [`crate::policy::scopes::advertised`] set, optionally
    /// narrowed by `REDMINE_MCP_SCOPES`.
    pub scopes: Vec<&'static str>,
    /// `REDMINE_OAUTH_SCOPE_ENFORCEMENT`: whether `tools/list` filtering and
    /// per-call scope denial are active. Default `true`; `false` is
    /// the documented migration escape hatch for tokens minted before the
    /// OAuth application advertised scopes (O11).
    pub scope_enforcement: bool,
}

/// `oauth-proxy` mode settings (P1). Wraps the same [`OAuthConfig`] `oauth`
/// mode uses — the introspection credential, cache TTL, advertised scopes,
/// and scope-enforcement flag have exactly one definition, shared by both
/// modes (C2) — plus the upstream OAuth client this server authenticates
/// *itself* to Redmine's authorization-code flow with, and the redirect-URI
/// policy DCR clients are checked against.
#[derive(Debug, Clone)]
pub struct OAuthProxyConfig {
    /// The bearer-token resource config shared with `oauth` mode.
    pub resource: OAuthConfig,
    /// `REDMINE_OAUTH_CLIENT_ID`: the upstream OAuth application's client
    /// id. Defaults to `resource.introspect_client_id`.
    pub upstream_client_id: String,
    /// `REDMINE_OAUTH_CLIENT_SECRET`/`_FILE`. Defaults to
    /// `resource.introspect_client_secret`.
    pub upstream_client_secret: SecretString,
    /// `REDMINE_MCP_ALLOWED_CLIENT_REDIRECT_URIS` (P7).
    pub redirects: crate::policy::redirect::RedirectPolicy,
}

/// `REDMINE_OAUTH_DISCOVERY_AS` (D3): which authorization server this
/// deployment's RFC 8414 document names itself as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryAs {
    /// Default: the document is served at
    /// `/.well-known/oauth-authorization-server{mcp_path}` with
    /// `issuer = REDMINE_URL`.
    Redmine,
    /// Opt-in, for clients (e.g. Cursor) that probe the canonical root
    /// well-known location: the document is served at
    /// `/.well-known/oauth-authorization-server` with
    /// `issuer = REDMINE_MCP_BASE_URL`, and the suffixed path 404s.
    SelfHosted,
}

impl DiscoveryAs {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Redmine => "redmine",
            Self::SelfHosted => "self",
        }
    }
}

/// Zero-sized proof that `REDMINE_PER_USER_TRUST_PROXY=true` was set. Only
/// constructible inside this module's validation.
#[derive(Debug, Clone, Copy)]
pub struct ProxyTrust(());

/// Which transport the CLI selected. Parsed into a [`TransportConfig`] by
/// [`Config::from_map`], which is where the HTTP variant's settings come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Stdio,
    Http,
}

/// The transport the server will run over, with its validated settings.
#[derive(Debug, Clone)]
pub enum TransportConfig {
    Stdio,
    // Boxed: `HttpConfig` (which carries a `Url`, several `String`s, and a
    // `Vec`) is large enough that an unboxed variant would make every
    // `TransportConfig` — including every `Stdio` one — pay for the size of
    // the bigger variant.
    Http(Box<HttpConfig>),
}

impl TransportConfig {
    /// `"stdio"` or `"http"`, for logs and `get_mcp_server_info`.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Http(_) => "http",
        }
    }

    #[must_use]
    pub fn as_http(&self) -> Option<&HttpConfig> {
        match self {
            Self::Http(http) => Some(http),
            Self::Stdio => None,
        }
    }
}

/// Streamable-HTTP transport settings.
///
/// `allowed_hosts`, `allowed_origins`, and `max_request_body_bytes` are handed
/// straight to rmcp's `StreamableHttpServerConfig`, which implements the
/// corresponding edge checks itself; this struct only validates and derives
/// them.
#[derive(Debug, Clone)]
pub struct HttpConfig {
    /// `SERVER_HOST` + `SERVER_PORT`.
    pub bind: SocketAddr,
    /// `FASTMCP_STREAMABLE_HTTP_PATH`.
    pub mcp_path: String,
    /// Accepted `Host` authorities. An **empty** list means rmcp allows every
    /// host, so this is only ever empty when `REDMINE_MCP_ALLOWED_HOSTS=*` was
    /// set explicitly.
    pub allowed_hosts: Vec<String>,
    /// Accepted browser origins. Empty disables Origin validation (rmcp's
    /// default) and suppresses the CORS layer entirely.
    pub allowed_origins: Vec<String>,
    pub max_request_body_bytes: usize,
    /// How long a `/readyz` probe result stays cached.
    pub health_ttl: Duration,
    /// Applied to the health routes only — never to the MCP route, whose
    /// responses may be long-lived SSE streams.
    pub request_timeout: Duration,
    /// The origin clients use to reach `/files/{uuid}` URLs
    /// (`get_redmine_attachment`). Derived from `PUBLIC_HOST`/
    /// `PUBLIC_PORT`/`PUBLIC_SCHEME` when `PUBLIC_HOST` is set, or from the
    /// bind address for a loopback bind — see `parse_public_base`.
    pub public_base: Url,
    /// See [`RateLimitConfig`].
    pub rate_limit: RateLimitConfig,
}

/// `crate::ratelimit`'s per-key token-bucket settings (RL2/RL4).
/// Two classes: **standard** (`/mcp`, `/files/{uuid}`) and **strict** (the
/// unauthenticated, state-allocating `oauth-proxy` endpoints). Ignored
/// entirely on `stdio` (Z3).
#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    /// `REDMINE_MCP_RATE_LIMIT_ENABLED`. `false` constructs no limiter: no
    /// request is ever rejected for rate (RL9).
    pub enabled: bool,
    /// `REDMINE_MCP_RATE_LIMIT_RPS`: the standard class's refill rate.
    pub standard_rps: u32,
    /// `REDMINE_MCP_RATE_LIMIT_BURST`: the standard class's bucket capacity.
    pub standard_burst: u32,
    /// `REDMINE_MCP_RATE_LIMIT_AUTH_RPS`: the strict class's refill rate.
    pub strict_rps: u32,
    /// `REDMINE_MCP_RATE_LIMIT_AUTH_BURST`: the strict class's bucket
    /// capacity.
    pub strict_burst: u32,
    /// `REDMINE_MCP_RATE_LIMIT_MAX_KEYS`: the hard cap on each class's
    /// bucket map (RL7).
    pub max_keys: usize,
}

const DEFAULT_MAX_RESPONSE_ITEMS: usize = 200;
const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;
const DEFAULT_SERVER_PORT: u16 = 8000;
const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;
const MIN_MAX_REQUEST_BODY_BYTES: usize = 1024;
const MAX_HEALTH_TTL_SECONDS: u64 = 3600;
/// rmcp's own default, restated here because we must never let the list go
/// empty by accident (an empty list means "allow every host").
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// RL9's proposed defaults: an order of magnitude above a real client's
/// rate, orders below a flood.
const DEFAULT_RATE_LIMIT_RPS: u32 = 10;
const DEFAULT_RATE_LIMIT_BURST: u32 = 40;
const DEFAULT_RATE_LIMIT_AUTH_RPS: u32 = 1;
const DEFAULT_RATE_LIMIT_AUTH_BURST: u32 = 10;
const DEFAULT_RATE_LIMIT_MAX_KEYS: usize = 10_000;

/// Which plugin-gated tools and issue-tool parameters are enabled. A gated
/// tool whose flag is off is absent from `tools/list`; a gated parameter
/// whose flag is off fails with `MISCONFIGURED`.
#[derive(Debug, Clone, Copy, Default, serde::Serialize, schemars::JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "six independent, unrelated plugin toggles, each with its own env var"
)]
pub struct PluginFlags {
    pub agile: bool,
    pub checklists: bool,
    pub products: bool,
    pub crm: bool,
    pub dmsf: bool,
    pub tags: bool,
}

/// Local attachment-store and upload settings, validated together at startup.
#[derive(Debug, Clone)]
pub struct AttachmentConfig {
    /// `ATTACHMENTS_DIR`. Created `0700` at startup by `AttachmentStore::init`.
    pub dir: PathBuf,
    /// `ATTACHMENT_MAX_DOWNLOAD_BYTES`: the per-file cap.
    pub max_download_bytes: u64,
    /// `ATTACHMENT_STORE_MAX_BYTES`: the whole-store cap, enforced to be
    /// `>= max_download_bytes` at startup.
    pub store_max_bytes: u64,
    /// `AUTO_CLEANUP_ENABLED`: whether the background sweeper task runs.
    pub auto_cleanup_enabled: bool,
    /// `CLEANUP_INTERVAL_MINUTES`: how often the sweeper runs.
    pub cleanup_interval: Duration,
    /// `ATTACHMENT_EXPIRES_MINUTES`: how long a served file stays fetchable.
    pub expires_after: Duration,
    /// `REDMINE_MCP_UPLOAD_FILE_ROOTS`: allowed roots for `upload_file`'s
    /// `file_path` source. Empty means every `file_path` upload is refused.
    pub upload_file_roots: Vec<PathBuf>,
    /// `REDMINE_MCP_EXPOSE_ADMIN_TOOLS`: gates `cleanup_attachment_files`.
    pub expose_admin_tools: bool,
    /// `REDMINE_PUBLIC_URL`: rewrites `content_url` values whose origin
    /// matches `REDMINE_URL`'s. `None` disables the rewrite.
    pub public_url_rewrite: Option<Url>,
}

/// One entry of `REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS`: a plain string, or
/// an array of strings for a `multiple = true` field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustomFieldDefaultValue {
    Single(String),
    Multiple(Vec<String>),
}

/// `REDMINE_AUTOFILL_REQUIRED_CUSTOM_FIELDS` /
/// `REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS`: recovery values for a required
/// issue custom field Redmine rejected as blank. `defaults` is keyed by the
/// name exactly as given in the JSON object — matching against a Redmine
/// custom field's display name is case-/punctuation-insensitive and happens
/// where every other such match already happens, in
/// `tools::custom_fields`, not here.
#[derive(Debug, Clone, Default)]
pub struct CustomFieldConfig {
    pub autofill_required: bool,
    pub defaults: BTreeMap<String, CustomFieldDefaultValue>,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{var} is required because {because}")]
    Missing {
        var: &'static str,
        because: &'static str,
    },
    #[error("{var} is invalid ({expected}) because {because}")]
    Invalid {
        var: &'static str,
        expected: &'static str,
        because: String,
    },
    #[error("conflicting configuration: {because}")]
    Conflict { because: String },
}

fn optional(vars: &EnvMap, var: &str) -> Option<String> {
    vars.get(var).filter(|v| !v.is_empty()).cloned()
}

fn required(
    vars: &EnvMap,
    var: &'static str,
    because: &'static str,
) -> Result<String, ConfigError> {
    // A whitespace-only value is no value: a blank client id would
    // otherwise boot and only fail downstream, unnamed.
    optional(vars, var)
        .filter(|v| !v.trim().is_empty())
        .ok_or(ConfigError::Missing { var, because })
}

/// An optional value that must not be whitespace-only when set: a
/// blank identity/path is a templating accident that would otherwise
/// boot and only fail downstream, unnamed. Every free-form
/// `optional()` consumer whose blank form no downstream parser
/// rejects (username, upstream client id, attachments dir) goes
/// through here, so the shapes cannot drift apart; the remaining
/// consumers reject blank in their own parse (enum, number, URL,
/// csv, path grammar) or warn by name (scopes, unused names).
fn optional_nonblank(
    vars: &EnvMap,
    var: &'static str,
    expected: &'static str,
) -> Result<Option<String>, ConfigError> {
    match optional(vars, var) {
        Some(value) if value.trim().is_empty() => Err(ConfigError::Invalid {
            var,
            expected,
            because: "the value is whitespace only; unset the variable instead of setting it blank"
                .to_string(),
        }),
        other => Ok(other),
    }
}

fn optional_bool(vars: &EnvMap, var: &'static str, default: bool) -> Result<bool, ConfigError> {
    match optional(vars, var) {
        None => Ok(default),
        Some(v) => match v.to_ascii_lowercase().as_str() {
            "true" | "1" => Ok(true),
            "false" | "0" => Ok(false),
            _ => Err(ConfigError::Invalid {
                var,
                expected: "a boolean (true/false)",
                because: "the value could not be parsed as a boolean".to_string(),
            }),
        },
    }
}

/// Reads `NAME` or `NAME_FILE` (Docker/K8s secrets). Both set is a
/// `Conflict`. Trims exactly one trailing newline from a file's contents.
/// A file that is empty once that newline is trimmed is `Invalid`: an
/// empty secret mount must not boot as an empty credential that only
/// fails downstream as a 401 (the inline form is already `Missing`).
fn secret(vars: &EnvMap, var: &'static str) -> Result<Option<SecretString>, ConfigError> {
    let file_var = format!("{var}_FILE");
    match (optional(vars, var), optional(vars, &file_var)) {
        (Some(_), Some(_)) => Err(ConfigError::Conflict {
            because: format!("both {var} and {var}_FILE are set; use only one"),
        }),
        (Some(v), None) => {
            // Whitespace-only is the inline form of the empty secret
            // file below: a templating accident, not a credential.
            if v.trim().is_empty() {
                return Err(ConfigError::Invalid {
                    var,
                    expected: "a non-empty secret",
                    because: "the value is empty or whitespace only".to_string(),
                });
            }
            Ok(Some(SecretString::from(v)))
        }
        (None, Some(path)) => {
            let contents = std::fs::read_to_string(&path).map_err(|e| ConfigError::Invalid {
                var,
                expected: "a readable file",
                because: format!("failed to read {var}_FILE: {e}"),
            })?;
            let trimmed = contents
                .strip_suffix("\r\n")
                .or_else(|| contents.strip_suffix('\n'))
                .unwrap_or(&contents);
            if trimmed.trim().is_empty() {
                return Err(ConfigError::Invalid {
                    var,
                    expected: "a non-empty secret",
                    because: format!("the file named by {var}_FILE is empty"),
                });
            }
            Ok(Some(SecretString::from(trimmed.to_string())))
        }
        (None, None) => Ok(None),
    }
}

/// Upper bound on a `REDMINE_SSL_CERT`/`REDMINE_SSL_CLIENT_CERT` file.
/// A full public CA bundle is well under this; anything larger is not a
/// certificate file and is refused rather than read whole.
const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;

/// Read the PEM file named by `var`, bounded by [`MAX_PEM_FILE_BYTES`].
/// The path itself is never echoed in an error, matching `secret`.
fn pem_file(vars: &EnvMap, var: &'static str) -> Result<Option<Vec<u8>>, ConfigError> {
    use std::io::Read as _;

    let Some(path) = optional(vars, var) else {
        return Ok(None);
    };
    let invalid = |because: String| ConfigError::Invalid {
        var,
        expected: "a path to a readable PEM file",
        because,
    };
    let file = std::fs::File::open(&path)
        .map_err(|e| invalid(format!("failed to read the file named by {var}: {e}")))?;
    let mut pem = Vec::new();
    file.take(MAX_PEM_FILE_BYTES + 1)
        .read_to_end(&mut pem)
        .map_err(|e| invalid(format!("failed to read the file named by {var}: {e}")))?;
    if u64::try_from(pem.len()).unwrap_or(u64::MAX) > MAX_PEM_FILE_BYTES {
        return Err(invalid(format!(
            "the file named by {var} is larger than {MAX_PEM_FILE_BYTES} bytes"
        )));
    }
    Ok(Some(pem))
}

/// The PEM block labels in `pem`, in order. Only the `-----BEGIN <label>-----`
/// framing lines are read — the material itself is parsed (and, for a
/// client identity, cryptographically checked) by reqwest/rustls. This
/// count is what rejects shapes the parser tolerates silently: a second
/// private key, a second certificate, or a private key in a CA bundle.
fn pem_block_labels(pem: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(pem)
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("-----BEGIN ")?
                .strip_suffix("-----")
                .map(ToString::to_string)
        })
        .collect()
}

/// Any label ending in `PRIVATE KEY` is a private key, whatever prefix
/// the producing tool used (`RSA`, `EC`, `OPENSSH`, `DSA`, `ENCRYPTED`,
/// or a future one): enumerating prefixes is how a standard label
/// (`ENCRYPTED PRIVATE KEY`, openssl's PKCS#8 form) slips a key into a
/// CA bundle. Case and whitespace runs are normalised first, so a
/// non-canonical framing the PEM parser would ignore is still caught.
fn is_private_key_label(label: &str) -> bool {
    let normalised = label
        .split_whitespace()
        .map(str::to_ascii_uppercase)
        .collect::<Vec<_>>()
        .join(" ");
    normalised == "PRIVATE KEY" || normalised.ends_with(" PRIVATE KEY")
}

/// Validate a `REDMINE_SSL_CLIENT_CERT` PEM as exactly one certificate
/// and exactly one private key that belong together. `Identity::from_pem`
/// alone accepts a mismatched pair (and a second key), which then dies
/// unnamed when the HTTP client is built at startup; building a client
/// here surfaces that failure at parse time, naming the variable, so
/// `--print-config` refuses it too.
fn validate_client_identity(pem: &[u8]) -> Result<(), ConfigError> {
    let invalid = |because: &str| ConfigError::Invalid {
        var: "REDMINE_SSL_CLIENT_CERT",
        expected: "a path to a PEM file holding exactly one client certificate and its matching private key",
        because: because.to_string(),
    };
    let labels = pem_block_labels(pem);
    let certs = labels.iter().filter(|l| *l == "CERTIFICATE").count();
    let keys = labels.iter().filter(|l| is_private_key_label(l)).count();
    if certs != 1 || keys != 1 || labels.len() != 2 {
        return Err(invalid(
            "the file does not hold exactly one certificate and one private key",
        ));
    }
    let identity = reqwest::Identity::from_pem(pem)
        .map_err(|_| invalid("the file does not parse as a PEM client identity"))?;
    reqwest::Client::builder()
        .identity(identity)
        .build()
        .map_err(|_| {
            invalid("the certificate and private key do not belong together, or the key cannot be used for TLS client authentication")
        })?;
    Ok(())
}

fn parse_redmine(vars: &EnvMap) -> Result<RedmineConfig, ConfigError> {
    let raw = required(
        vars,
        "REDMINE_URL",
        "the server must know which Redmine instance to talk to",
    )?;
    let url: Url = raw.parse().map_err(|_| ConfigError::Invalid {
        var: "REDMINE_URL",
        expected: "a valid http(s) URL",
        because: "the value could not be parsed as a URL".to_string(),
    })?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(ConfigError::Invalid {
            var: "REDMINE_URL",
            expected: "an http or https URL",
            because: format!("scheme {:?} is not http/https", url.scheme()),
        });
    }
    reject_userinfo(
        &url,
        &raw,
        "REDMINE_URL",
        "the URL contains userinfo; put credentials in REDMINE_API_KEY instead",
    )?;
    reject_query_fragment(&url, "REDMINE_URL")?;
    reject_bad_url_host(&url, &raw, "REDMINE_URL")?;
    let ssl_verify = optional_bool(vars, "REDMINE_SSL_VERIFY", true)?;
    // Validated here, not only when the client is built, so
    // `--print-config` refuses a bad path or PEM too. The underlying
    // parse error is not echoed: it is not needed to fix the file, and
    // the client-cert file holds a private key.
    let ssl_cert_pem = match pem_file(vars, "REDMINE_SSL_CERT")? {
        None => None,
        Some(pem) => {
            let certs =
                reqwest::Certificate::from_pem_bundle(&pem).map_err(|_| ConfigError::Invalid {
                    var: "REDMINE_SSL_CERT",
                    expected: "a path to a PEM CA certificate bundle",
                    because: "the file does not parse as a PEM certificate bundle".to_string(),
                })?;
            if certs.is_empty() {
                return Err(ConfigError::Invalid {
                    var: "REDMINE_SSL_CERT",
                    expected: "a path to a PEM CA certificate bundle",
                    because: "the file contains no certificates".to_string(),
                });
            }
            if pem_block_labels(&pem)
                .iter()
                .any(|label| is_private_key_label(label))
            {
                return Err(ConfigError::Invalid {
                    var: "REDMINE_SSL_CERT",
                    expected: "a path to a PEM CA certificate bundle",
                    because: "the file contains a private key; a CA bundle holds certificates only (a client identity belongs in REDMINE_SSL_CLIENT_CERT)"
                        .to_string(),
                });
            }
            Some(pem)
        }
    };
    let ssl_client_cert_pem = match pem_file(vars, "REDMINE_SSL_CLIENT_CERT")? {
        None => None,
        Some(pem) => {
            validate_client_identity(&pem)?;
            Some(pem)
        }
    };
    let version = match optional(vars, "REDMINE_VERSION") {
        None => None,
        Some(raw) => Some(raw.parse().map_err(|()| ConfigError::Invalid {
            var: "REDMINE_VERSION",
            expected: "MAJOR.MINOR.PATCH, for example 7.0.3",
            because: format!("got {raw:?}"),
        })?),
    };
    let config = RedmineConfig {
        url,
        ssl_verify,
        ssl_cert_pem,
        ssl_client_cert_pem,
        version,
    };
    for warning in tls_warnings(&config, optional(vars, "REDMINE_SSL_VERIFY").is_some()) {
        tracing::warn!("{warning}");
    }
    Ok(config)
}

/// TLS settings that cannot take effect in the resolved configuration,
/// as warning messages for the caller to log. Pure, like
/// [`recognised_but_unused_warnings`], so the matrix is testable
/// without a tracing subscriber.
fn tls_warnings(redmine: &RedmineConfig, ssl_verify_set: bool) -> Vec<&'static str> {
    let mut warnings = Vec::new();
    if redmine.url.scheme() == "http" {
        if ssl_verify_set {
            warnings.push(
                "REDMINE_SSL_VERIFY is set but REDMINE_URL is http: no TLS handshake happens, so the verification setting has no effect",
            );
        }
        if redmine.ssl_cert_pem.is_some() {
            warnings.push(
                "REDMINE_SSL_CERT is set but REDMINE_URL is http: no TLS handshake happens, so the configured CA bundle is not used",
            );
        }
        if redmine.ssl_client_cert_pem.is_some() {
            warnings.push(
                "REDMINE_SSL_CLIENT_CERT is set but REDMINE_URL is http: no TLS handshake happens, so the configured client certificate is not presented",
            );
        }
    } else if !redmine.ssl_verify {
        warnings.push("REDMINE_SSL_VERIFY=false: TLS certificate verification is disabled");
        if redmine.ssl_cert_pem.is_some() {
            warnings.push(
                "REDMINE_SSL_CERT is set but REDMINE_SSL_VERIFY=false: certificate verification is disabled, so the configured CA bundle has no effect",
            );
        }
    }
    warnings
}
fn parse_bind(vars: &EnvMap) -> Result<SocketAddr, ConfigError> {
    // An IP literal, not a hostname: resolving a name at bind time would make
    // the interface the server actually listens on depend on DNS, which is not
    // something an operator should have to guess at.
    let ip: IpAddr = match optional(vars, "SERVER_HOST") {
        None => IpAddr::from([127, 0, 0, 1]),
        Some(raw) => raw.parse().map_err(|_| ConfigError::Invalid {
            var: "SERVER_HOST",
            expected: "an IP address literal (e.g. 127.0.0.1, ::1, 0.0.0.0)",
            because: "hostnames are rejected so the bound interface does not depend on DNS"
                .to_string(),
        })?,
    };
    let port = parse_port(vars, "SERVER_PORT")?.unwrap_or(DEFAULT_SERVER_PORT);
    Ok(SocketAddr::new(ip, port))
}

fn parse_port(vars: &EnvMap, var: &'static str) -> Result<Option<u16>, ConfigError> {
    let Some(raw) = optional(vars, var) else {
        return Ok(None);
    };
    // Digits only, like every authority surface: `+443` must not
    // boot here while being rejected there.
    if !is_valid_port(&raw) && raw != "0" {
        return Err(ConfigError::Invalid {
            var,
            expected: "a TCP port between 1 and 65535",
            because: "the value could not be parsed as a port number".to_string(),
        });
    }
    let port: u16 = raw.parse().map_err(|_| ConfigError::Invalid {
        var,
        expected: "a TCP port between 1 and 65535",
        because: "the value could not be parsed as a port number".to_string(),
    })?;
    if port == 0 {
        return Err(ConfigError::Invalid {
            var,
            expected: "a TCP port between 1 and 65535",
            because: "0 would bind an ephemeral port that no client could be told about"
                .to_string(),
        });
    }
    Ok(Some(port))
}

/// Path-segment guard for the MCP route: it is joined into an axum router, so
/// traversal, query, and fragment characters must not survive config parsing.
fn parse_mcp_path(vars: &EnvMap) -> Result<String, ConfigError> {
    const VAR: &str = "FASTMCP_STREAMABLE_HTTP_PATH";
    let Some(path) = optional(vars, VAR) else {
        return Ok("/mcp".to_string());
    };
    let invalid = |because: &str| ConfigError::Invalid {
        var: VAR,
        expected: "an absolute path with at least one segment, e.g. \"/mcp\"",
        because: because.to_string(),
    };
    if !path.starts_with('/') {
        return Err(invalid("the path does not start with \"/\""));
    }
    if path == "/" {
        return Err(invalid("\"/\" would shadow every other route"));
    }
    if path.contains("..") {
        return Err(invalid("the path contains \"..\""));
    }
    if path.contains(['?', '#']) {
        return Err(invalid("the path contains a query or fragment character"));
    }
    // `{}` is axum's path-capture syntax and `*` its wildcard: `/{x}` would
    // mount the MCP service at every single-segment path.
    if path.contains(['{', '}', '*']) {
        return Err(invalid("the path contains a route-pattern character"));
    }
    if path.chars().any(char::is_whitespace) {
        return Err(invalid("the path contains whitespace"));
    }
    // Character grammar: the value is boot-logged, summarized, and
    // concatenated into discovery URLs and a quoted WWW-Authenticate
    // parameter, while axum mounts the literal string. Only unreserved
    // and sub-delim path characters plus valid percent-encoding may
    // survive; dot segments (raw or percent-encoded) and interior
    // empty segments would make the advertised resource differ from
    // the served route under client normalization. A single trailing
    // slash is kept valid: it boots and hides nothing.
    let segments = path[1..].strip_suffix('/').unwrap_or(&path[1..]);
    for segment in segments.split('/') {
        if segment.is_empty() {
            return Err(invalid("the path contains an empty segment"));
        }
        let mut chars = segment.chars();
        let mut decoded = String::new();
        while let Some(c) = chars.next() {
            match c {
                '%' => {
                    let hex: String = chars.by_ref().take(2).collect();
                    if hex.len() != 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(invalid("the path contains invalid percent-encoding"));
                    }
                    let byte = u8::from_str_radix(&hex, 16)
                        .map_err(|_| invalid("the path contains invalid percent-encoding"))?;
                    decoded.push(byte as char);
                }
                c if c.is_ascii_alphanumeric()
                    || matches!(
                        c,
                        '-' | '.'
                            | '_'
                            | '~'
                            | '!'
                            | '$'
                            | '&'
                            | '\''
                            | '('
                            | ')'
                            | '+'
                            | ','
                            | ';'
                            | '='
                            | ':'
                            | '@'
                    ) =>
                {
                    decoded.push(c);
                }
                _ => return Err(invalid("the path contains a non-path character")),
            }
        }
        if decoded == "." || decoded == ".." {
            return Err(invalid("the path contains a dot segment"));
        }
    }
    Ok(path)
}

/// Parses `REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS`: a JSON object mapping a
/// custom field name to a default value (a string, or an array of strings
/// for a `multiple = true` field). Same "set but empty must not collapse
/// into unset" rule as [`parse_csv`]: `{}` is rejected, not silently ignored.
/// Never echoes the configured name or value in an error — both can be
/// business-sensitive (F34's redaction concern extends to a boot error a
/// misconfigured deployment might forward to a log aggregator).
fn parse_custom_field_defaults(
    vars: &EnvMap,
) -> Result<BTreeMap<String, CustomFieldDefaultValue>, ConfigError> {
    const VAR: &str = "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS";
    let Some(raw) = optional(vars, VAR) else {
        return Ok(BTreeMap::new());
    };
    let invalid = |because: &'static str| ConfigError::Invalid {
        var: VAR,
        expected: "a JSON object mapping custom field name to a string or an array of strings",
        because: because.to_string(),
    };
    let parsed: serde_json::Value =
        serde_json::from_str(&raw).map_err(|_| invalid("the value is not valid JSON"))?;
    let serde_json::Value::Object(map) = parsed else {
        return Err(invalid("the value is not a JSON object"));
    };
    if map.is_empty() {
        return Err(invalid(
            "the object has no entries; unset the variable instead of setting it empty",
        ));
    }
    let mut defaults = BTreeMap::new();
    for (name, value) in map {
        let parsed_value = match value {
            serde_json::Value::String(s) => CustomFieldDefaultValue::Single(s),
            serde_json::Value::Array(items) => {
                let mut strings = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        serde_json::Value::String(s) => strings.push(s),
                        _ => {
                            return Err(invalid("an array entry is not a string"));
                        }
                    }
                }
                CustomFieldDefaultValue::Multiple(strings)
            }
            _ => {
                return Err(invalid(
                    "an entry's value is neither a string nor an array of strings",
                ));
            }
        };
        defaults.insert(name, parsed_value);
    }
    Ok(defaults)
}

fn parse_custom_fields(vars: &EnvMap) -> Result<CustomFieldConfig, ConfigError> {
    let autofill_required = optional_bool(vars, "REDMINE_AUTOFILL_REQUIRED_CUSTOM_FIELDS", false)?;
    let defaults = parse_custom_field_defaults(vars)?;
    // The autofill-off / read-only warnings for `defaults` live in
    // `recognised_but_unused_warnings`, with every other gated-off name.
    Ok(CustomFieldConfig {
        autofill_required,
        defaults,
    })
}

/// Splits a comma-separated variable, rejecting a value that is present but
/// contains no usable entries.
///
/// "Set, but empty after parsing" must never collapse into "unset": for both
/// allowlists that would silently turn a control *off* while the operator
/// believes they configured it.
fn parse_csv(vars: &EnvMap, var: &'static str) -> Result<Option<Vec<String>>, ConfigError> {
    let Some(raw) = optional(vars, var) else {
        return Ok(None);
    };
    let entries: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if entries.is_empty() {
        return Err(ConfigError::Invalid {
            var,
            expected: "a comma-separated list with at least one entry",
            because: "the value contains only separators and whitespace; unset the variable \
                      instead of setting it empty"
                .to_string(),
        });
    }
    Ok(Some(entries))
}

fn parse_allowed_origins(vars: &EnvMap) -> Result<Vec<String>, ConfigError> {
    const VAR: &str = "REDMINE_MCP_ALLOWED_ORIGINS";
    let Some(mut origins) = parse_csv(vars, VAR)? else {
        return Ok(Vec::new());
    };
    let invalid = |because: String| ConfigError::Invalid {
        var: VAR,
        expected: "a comma-separated list of absolute origins",
        because,
    };
    for origin in &mut origins {
        if origin == "*" {
            return Err(invalid(
                "\"*\" would allow any site in a browser to drive this server; list the exact \
                 origins instead"
                    .to_string(),
            ));
        }
        // `Origin: null` is what a sandboxed iframe, a `data:` document, and a
        // redirected cross-origin request all send, so allowlisting it grants
        // access to a set nobody can enumerate.
        if origin.eq_ignore_ascii_case("null") {
            return Err(invalid(
                "\"null\" is sent by sandboxed iframes and data: documents, so it is not an \
                 origin that can be granted access"
                    .to_string(),
            ));
        }
        // Userinfo can never appear in a browser Origin, and the entry
        // is logged verbatim at boot: reject `@` anywhere in the entry
        // (an authority-segment check is bypassed by empty-authority
        // forms like `https:///user:pass@host`), without echoing it.
        let authority = origin
            .split_once("://")
            .map_or(origin.as_str(), |(_, rest)| rest)
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        if origin.contains('@') {
            return Err(invalid(
                "an origin must not contain userinfo (embedded credentials)".to_string(),
            ));
        }
        if !origin.contains("://") {
            // No echo of the entry: a malformed form may still carry
            // embedded credentials.
            return Err(invalid(
                "an origin has no scheme; write e.g. \"https://app.example.com\"".to_string(),
            ));
        }
        // Raw shape first: URL parsing normalizes dot segments and
        // treats backslash as a separator, which would launder a
        // credential-bearing path into a bare origin while the raw
        // entry is stored and boot-logged verbatim.
        let rest = origin.split_once("://").map_or("", |(_, rest)| rest);
        let remainder = rest.find(['/', '?', '#', '\\']).map_or("", |i| &rest[i..]);
        if origin.contains(['\\', '\t', '\r', '\n']) || !matches!(remainder, "" | "/") {
            return Err(invalid(
                "an origin must not contain a path, query string, or fragment".to_string(),
            ));
        }
        let url: Url = origin
            .parse()
            .map_err(|_| invalid("an origin could not be parsed as a URL".to_string()))?;
        if url.scheme() != "http" && url.scheme() != "https" {
            return Err(invalid(
                "an origin scheme must be \"http\" or \"https\"".to_string(),
            ));
        }
        let Some(host) = url.host_str() else {
            return Err(invalid("an origin has no host".to_string()));
        };
        if !is_valid_hostname(host) {
            return Err(invalid(
                "an origin host is not a valid hostname".to_string(),
            ));
        }
        // A present-but-empty or zero port reads as unspecified
        // (match-any-port) downstream; the raw authority carries it.
        if raw_port(authority).is_some_and(|port| !is_valid_port(port)) {
            return Err(invalid("an origin port is invalid".to_string()));
        }
        // Store the canonical serialization (lowercase/IDNA host,
        // default port dropped): a verbatim non-canonical entry can
        // never match a browser Origin. rmcp silently drops entries it
        // cannot parse and the CORS layer needs each one as a
        // `HeaderValue`, so reject here if that view would diverge.
        *origin = url.origin().ascii_serialization();
        if http::HeaderValue::from_str(origin).is_err() {
            return Err(invalid(
                "an origin cannot be sent as an HTTP header value".to_string(),
            ));
        }
    }
    Ok(origins)
}

/// Derives the `Host` allowlist, or fails when a non-loopback bind leaves it
/// underivable.
///
/// An empty allowlist means *allow every host* in rmcp, and `Host` is the only
/// signal that distinguishes a DNS-rebinding request from a legitimate one (the
/// browser considers it same-origin, so CORS never runs). So a bind we cannot
/// derive an allowlist for is refused at startup rather than served with the
/// check silently off.
fn parse_allowed_hosts(vars: &EnvMap, bind: SocketAddr) -> Result<Vec<String>, ConfigError> {
    const VAR: &str = "REDMINE_MCP_ALLOWED_HOSTS";
    if let Some(explicit) = parse_csv(vars, VAR)? {
        if explicit.iter().any(|h| h == "*") {
            // Only as the sole entry: `a.example.com,*` silently discarding
            // `a.example.com` and disabling the check would be the worst kind
            // of surprise, since it reads like it narrows the list.
            if explicit.len() > 1 {
                return Err(ConfigError::Invalid {
                    var: VAR,
                    expected: "either a list of hosts or the single value \"*\"",
                    because: "\"*\" disables Host validation entirely, so combining it with \
                              specific hosts is contradictory"
                        .to_string(),
                });
            }
            tracing::warn!(
                "REDMINE_MCP_ALLOWED_HOSTS=*: Host validation is disabled, so this server accepts \
                 requests for any hostname and cannot detect DNS rebinding. Only safe behind a \
                 proxy that validates Host itself."
            );
            return Ok(Vec::new());
        }
        for host in &explicit {
            validate_authority(VAR, host)?;
        }
        return Ok(explicit.iter().map(|h| canonical_authority(h)).collect());
    }

    let public_port = parse_port(vars, "PUBLIC_PORT")?;
    let public_host = optional(vars, "PUBLIC_HOST");
    if public_host.is_none() && public_port.is_some() {
        return Err(ConfigError::Conflict {
            because:
                "PUBLIC_PORT is set without PUBLIC_HOST; it only qualifies a PUBLIC_HOST entry \
                      in the Host allowlist"
                    .to_string(),
        });
    }

    let Some(host) = public_host else {
        if bind.ip().is_loopback() {
            return Ok(LOOPBACK_HOSTS.iter().map(ToString::to_string).collect());
        }
        return Err(ConfigError::Missing {
            var: "PUBLIC_HOST",
            because: "SERVER_HOST is not a loopback address, so the Host allowlist cannot be \
                      derived. Set PUBLIC_HOST to the hostname clients use to reach this server, \
                      or set REDMINE_MCP_ALLOWED_HOSTS explicitly (\"*\" disables Host validation \
                      entirely — only do this when a reverse proxy already validates Host).",
        });
    };
    validate_authority("PUBLIC_HOST", &host)?;

    let mut hosts: Vec<String> = LOOPBACK_HOSTS.iter().map(ToString::to_string).collect();
    // A port-less entry matches *any* port in rmcp, so adding both `host` and
    // `host:port` would make `host:port` — and therefore `PUBLIC_PORT` —
    // decorative. Pin the port only when the operator asked for one.
    hosts.push(match public_port {
        // A bare IPv6 host is portless; bracket it before pinning.
        Some(port) if host.parse::<std::net::Ipv6Addr>().is_ok() => {
            canonical_authority(&format!("[{host}]:{port}"))
        }
        Some(port) => canonical_authority(&format!("{host}:{port}")),
        None => canonical_authority(&host),
    });
    hosts.dedup();
    Ok(hosts)
}

/// Rejects a `Host` allowlist entry that rmcp could not match against
/// anything. rmcp falls back to treating an unparseable entry as a literal
/// hostname, so a malformed one silently matches nothing rather than erroring.
fn validate_authority(var: &'static str, value: &str) -> Result<(), ConfigError> {
    // `http::uri::Authority` accepts userinfo, but a Host allowlist entry
    // is a bare hostname: embedded credentials would be stored and
    // boot-logged verbatim. Reject without echoing the value.
    if value.contains('@') {
        return Err(ConfigError::Invalid {
            var,
            expected: "a hostname, optionally with a port (e.g. \"mcp.example.com:8000\")",
            because: "the value contains userinfo (embedded credentials)".to_string(),
        });
    }
    let invalid = |because: &str| ConfigError::Invalid {
        var,
        expected: "a hostname, optionally with a port (e.g. \"mcp.example.com:8000\")",
        // No echo: a malformed authority may carry credentials or a
        // secret-bearing path/query.
        because: because.to_string(),
    };
    if value.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    // A bracketed IP literal may be followed only by an optional
    // :port; any other suffix is laundered past Authority::host().
    if let Some(rest) = value.strip_prefix('[') {
        let Some((_, remainder)) = rest.split_once(']') else {
            return Err(invalid("the value is not a valid host authority"));
        };
        if !remainder.is_empty() && !remainder.starts_with(':') {
            return Err(invalid("the value is not a valid host authority"));
        }
    }
    let authority = http::uri::Authority::try_from(value)
        .map_err(|_| invalid("the value is not a valid host authority"))?;
    if !is_valid_hostname(authority.host()) {
        return Err(invalid("the value is not a valid hostname"));
    }
    // A present-but-malformed or zero port reads as unspecified
    // (match-any-port) downstream, silently widening the allowlist.
    if raw_port(value).is_some_and(|port| !is_valid_port(port)) {
        return Err(invalid("the value has an invalid port"));
    }
    Ok(())
}

/// Canonical stored form of a validated authority entry: IP literals
/// in canonical spelling (bracketed IPv6 only when a port follows,
/// matching the loopback entries), hostnames lowercased. A verbatim
/// non-canonical entry could never match a request authority.
fn canonical_authority(value: &str) -> String {
    if let Some(ip) = canonical_ip(value) {
        return canonical_ip_form(ip, false);
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        match rest.split_once(']') {
            Some((inner, suffix)) => (inner, suffix.strip_prefix(':')),
            None => (value, None),
        }
    } else {
        match value.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (value, None),
        }
    };
    let host = match canonical_ip(host) {
        Some(ip) => canonical_ip_form(ip, port.is_some()),
        None => host.to_ascii_lowercase(),
    };
    match port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

/// `PUBLIC_SCHEME` defaults to `https` only when `PUBLIC_PORT == 443`,
/// since that is the one case where guessing `http` would almost certainly
/// be wrong (a TLS-terminating proxy on the standard HTTPS port).
fn parse_public_scheme(
    vars: &EnvMap,
    public_port: Option<u16>,
) -> Result<&'static str, ConfigError> {
    match optional(vars, "PUBLIC_SCHEME").as_deref() {
        None => Ok(if public_port == Some(443) {
            "https"
        } else {
            "http"
        }),
        Some("http") => Ok("http"),
        Some("https") => Ok("https"),
        // No echo: it is a public_base URL component and a
        // credential-shaped value must not reach the boot error.
        Some(_) => Err(ConfigError::Invalid {
            var: "PUBLIC_SCHEME",
            expected: "\"http\" or \"https\"",
            because: "the value is neither \"http\" nor \"https\"".to_string(),
        }),
    }
}

/// Origin for `/files/{uuid}` URLs.
///
/// With `PUBLIC_HOST` set, builds `{PUBLIC_SCHEME}://{PUBLIC_HOST}[:{PUBLIC_PORT}]`.
/// Without it, only a loopback bind can derive one (`http://<bind-ip>:<port>`,
/// which is correct for a client on the same machine); a non-loopback bind
/// without `PUBLIC_HOST` is a `Missing` error here even if
/// `REDMINE_MCP_ALLOWED_HOSTS` was set explicitly and so bypassed
/// [`parse_allowed_hosts`]'s own `PUBLIC_HOST` requirement — an
/// unreachable `0.0.0.0`-hosted URL is worse than refusing to start.
fn public_base_from_loopback_bind(bind: SocketAddr) -> Result<String, ConfigError> {
    if !bind.ip().is_loopback() {
        return Err(ConfigError::Missing {
            var: "PUBLIC_HOST",
            because: "SERVER_HOST is not a loopback address, so the public URL used to build \
                      /files/{uuid} links cannot be derived without PUBLIC_HOST",
        });
    }
    let host = match bind.ip() {
        IpAddr::V6(ip) => format!("[{ip}]"),
        IpAddr::V4(ip) => ip.to_string(),
    };
    Ok(format!("http://{host}:{}", bind.port()))
}

fn parse_public_base(vars: &EnvMap, bind: SocketAddr) -> Result<Url, ConfigError> {
    let public_port = parse_port(vars, "PUBLIC_PORT")?;
    let public_host = optional(vars, "PUBLIC_HOST");
    let scheme = parse_public_scheme(vars, public_port)?;
    if let Some(host) = &public_host {
        // Unconditional: with an explicit REDMINE_MCP_ALLOWED_HOSTS the
        // derived-allowlist validation never runs, and a path/query/
        // fragment form would be emitted to clients in /files URLs.
        validate_authority("PUBLIC_HOST", host)?;
    }
    let raw = if let Some(host) = public_host {
        if public_port.is_some() && canonical_ip(&host).is_none() && raw_port(&host).is_some() {
            return Err(ConfigError::Conflict {
                because: "PUBLIC_HOST already carries a port and PUBLIC_PORT is also set; \
                          set the port in exactly one of them"
                    .to_string(),
            });
        }
        // A bare IPv6 literal needs brackets in a URL authority.
        let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]")
        } else {
            host
        };
        match public_port {
            Some(port) => format!("{scheme}://{host}:{port}"),
            None => format!("{scheme}://{host}"),
        }
    } else {
        public_base_from_loopback_bind(bind)?
    };
    let url: Url = raw.parse().map_err(|_| ConfigError::Invalid {
        var: "PUBLIC_HOST",
        expected: "a value that, combined with PUBLIC_SCHEME/PUBLIC_PORT, forms a valid URL",
        // No echo of the raw value: it may carry embedded credentials.
        because: "the combined value could not be parsed as a URL".to_string(),
    })?;
    reject_userinfo(&url, &raw, "PUBLIC_HOST", "the value contains userinfo")?;
    Ok(url)
}

fn parse_http(vars: &EnvMap) -> Result<HttpConfig, ConfigError> {
    let bind = parse_bind(vars)?;
    let allowed_hosts = parse_allowed_hosts(vars, bind)?;
    // The invariant the whole derivation exists to hold, restated where it can
    // actually fail: an empty list is *allow every host* in rmcp, so it must
    // only ever be reachable by asking for it by name.
    if allowed_hosts.is_empty()
        && optional(vars, "REDMINE_MCP_ALLOWED_HOSTS").as_deref() != Some("*")
    {
        return Err(ConfigError::Invalid {
            var: "REDMINE_MCP_ALLOWED_HOSTS",
            expected: "a non-empty Host allowlist",
            because: "the derived allowlist came out empty, which would disable Host validation; \
                      set REDMINE_MCP_ALLOWED_HOSTS=* if that is genuinely intended"
                .to_string(),
        });
    }

    let max_request_body_bytes = match optional(vars, "REDMINE_MCP_MAX_REQUEST_BODY_BYTES") {
        None => DEFAULT_MAX_REQUEST_BODY_BYTES,
        Some(raw) => {
            let invalid = |because: String| ConfigError::Invalid {
                var: "REDMINE_MCP_MAX_REQUEST_BODY_BYTES",
                expected: "a byte count between 1024 and 71303168",
                because,
            };
            let bytes: usize = raw.parse().map_err(|_| {
                invalid("the value could not be parsed as a byte count".to_string())
            })?;
            if !(MIN_MAX_REQUEST_BODY_BYTES..=MAX_HTTP_REQUEST_BODY_BYTES).contains(&bytes) {
                return Err(invalid(format!("{bytes} is outside the accepted range")));
            }
            bytes
        }
    };

    let health_ttl_seconds = match optional(vars, "HEALTH_INTROSPECTION_TTL_SECONDS") {
        None => 30,
        Some(raw) => {
            let invalid = |because: String| ConfigError::Invalid {
                var: "HEALTH_INTROSPECTION_TTL_SECONDS",
                expected: "a number of seconds between 0 and 3600",
                because,
            };
            let seconds: u64 = raw
                .parse()
                .map_err(|_| invalid("the value could not be parsed as a number".to_string()))?;
            if seconds > MAX_HEALTH_TTL_SECONDS {
                return Err(invalid(format!("{seconds} is longer than an hour")));
            }
            seconds
        }
    };

    Ok(HttpConfig {
        bind,
        mcp_path: parse_mcp_path(vars)?,
        allowed_hosts,
        allowed_origins: parse_allowed_origins(vars)?,
        max_request_body_bytes,
        health_ttl: Duration::from_secs(health_ttl_seconds),
        request_timeout: Duration::from_secs(10),
        public_base: parse_public_base(vars, bind)?,
        rate_limit: parse_rate_limit(vars)?,
    })
}

/// Validates `REDMINE_MCP_BASE_URL`: absolute, scheme `http`/`https`,
/// valid hostname, non-zero port, no userinfo, no query, no fragment. A trailing slash is not rejected — Url
/// forces one on a root path regardless — but every consumer that appends a
/// path to this value (the `WWW-Authenticate` challenge, discovery documents)
/// must strip it first; see `auth::oauth`'s challenge builder.
///
/// Non-`https` on a non-loopback host is a startup `WARN`, not an error:
/// local development over loopback (and Docker-internal hostnames) is
/// legitimate, but this value is embedded in a challenge every OAuth client
/// receives, so a production deployment serving it over plain HTTP is worth
/// flagging.
fn parse_oauth_base_url(vars: &EnvMap) -> Result<Url, ConfigError> {
    const VAR: &str = "REDMINE_MCP_BASE_URL";
    let raw = required(
        vars,
        VAR,
        "oauth auth mode requires the server's own public base URL",
    )?;
    let url: Url = raw.parse().map_err(|_| ConfigError::Invalid {
        var: VAR,
        expected: "an absolute http(s) URL with no userinfo, query, or fragment",
        because: "the value could not be parsed as a URL".to_string(),
    })?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(ConfigError::Invalid {
            var: VAR,
            expected: "an http or https URL",
            because: format!("scheme {:?} is not http/https", url.scheme()),
        });
    }
    reject_userinfo(&url, &raw, VAR, "the URL contains userinfo")?;
    reject_bad_url_host(&url, &raw, VAR)?;
    reject_query_fragment(&url, VAR)?;
    let is_loopback = url.host_str().is_some_and(|host| {
        host.eq_ignore_ascii_case("localhost")
            || canonical_ip(host).is_some_and(|ip| ip.is_loopback())
    });
    if url.scheme() == "http" && !is_loopback {
        tracing::warn!(
            base_url = %url,
            "REDMINE_MCP_BASE_URL uses http on a non-loopback host: this value is embedded in \
             the WWW-Authenticate challenge and every OAuth discovery document, so it should be \
             https in production"
        );
    }
    Ok(url)
}

const DEFAULT_OAUTH_TOKEN_CACHE_TTL_SECONDS: u64 = 60;
const MAX_OAUTH_TOKEN_CACHE_TTL_SECONDS: u64 = 3600;

/// `REDMINE_OAUTH_TOKEN_CACHE_TTL_SECONDS`: `0..=3600`, default `60`. `0`
/// disables caching entirely — unlike [`positive_u64`], `0` is an accepted
/// value here.
fn parse_token_cache_ttl(vars: &EnvMap) -> Result<Duration, ConfigError> {
    const VAR: &str = "REDMINE_OAUTH_TOKEN_CACHE_TTL_SECONDS";
    let Some(raw) = optional(vars, VAR) else {
        return Ok(Duration::from_secs(DEFAULT_OAUTH_TOKEN_CACHE_TTL_SECONDS));
    };
    let invalid = |because: String| ConfigError::Invalid {
        var: VAR,
        expected: "a number of seconds between 0 and 3600",
        because,
    };
    let seconds: u64 = raw
        .parse()
        .map_err(|_| invalid("the value could not be parsed as a number".to_string()))?;
    if seconds > MAX_OAUTH_TOKEN_CACHE_TTL_SECONDS {
        return Err(invalid(format!("{seconds} is longer than an hour")));
    }
    Ok(Duration::from_secs(seconds))
}

/// `REDMINE_OAUTH_SCOPE_ENFORCEMENT`: `"on"` (default) or `"off"` (S9, O11).
/// `off` is the documented migration escape hatch, so it logs a startup
/// `WARN` naming the consequence rather than passing silently.
fn parse_scope_enforcement(vars: &EnvMap) -> Result<bool, ConfigError> {
    const VAR: &str = "REDMINE_OAUTH_SCOPE_ENFORCEMENT";
    match optional(vars, VAR).as_deref() {
        None | Some("on") => Ok(true),
        Some("off") => {
            tracing::warn!(
                "REDMINE_OAUTH_SCOPE_ENFORCEMENT=off: every authenticated token can see and \
                 call every tool, regardless of its OAuth scopes; this is intended only as a \
                 migration path for tokens minted before scope enforcement existed"
            );
            Ok(false)
        }
        Some(other) => Err(ConfigError::Invalid {
            var: VAR,
            expected: "one of \"on\", \"off\"",
            because: format!("got {other:?}"),
        }),
    }
}

/// `REDMINE_OAUTH_DISCOVERY_AS`: `"redmine"` (default) or `"self"`.
fn parse_discovery_as(vars: &EnvMap) -> Result<DiscoveryAs, ConfigError> {
    match optional(vars, "REDMINE_OAUTH_DISCOVERY_AS").as_deref() {
        None | Some("redmine") => Ok(DiscoveryAs::Redmine),
        Some("self") => Ok(DiscoveryAs::SelfHosted),
        Some(other) => Err(ConfigError::Invalid {
            var: "REDMINE_OAUTH_DISCOVERY_AS",
            expected: "one of \"redmine\", \"self\"",
            because: format!("got {other:?}"),
        }),
    }
}

/// `REDMINE_MCP_SCOPES`: narrows `full` (D2), in both `oauth` and
/// `oauth-proxy` (the shared resource parse). Unset, empty, or blank
/// leaves `full` untouched; empty/blank warn at startup (see
/// [`empty_value_warnings`] / [`recognised_but_unused_warnings`]) rather
/// than silently advertising the full set.
fn parse_scopes(vars: &EnvMap, full: Vec<&'static str>) -> Result<Vec<&'static str>, ConfigError> {
    let Some(raw) = optional(vars, "REDMINE_MCP_SCOPES") else {
        return Ok(full);
    };
    crate::policy::scopes::narrow(&full, &raw).map_err(|because| ConfigError::Invalid {
        var: "REDMINE_MCP_SCOPES",
        expected: "a whitespace-separated subset of the scopes this server advertises",
        because,
    })
}

fn parse_auth(
    vars: &EnvMap,
    transport: TransportKind,
    read_only: bool,
    plugins: PluginFlags,
) -> Result<AuthMode, ConfigError> {
    let mode = optional(vars, "REDMINE_AUTH_MODE").unwrap_or_else(|| "legacy".to_string());
    match mode.as_str() {
        "legacy" => {
            // Exactly one credential source: an API key, or a
            // username/password pair sent as HTTP Basic auth. Both set
            // is a conflict rather than a silent precedence — which
            // identity the server acts as must never be a guess.
            let api_key = secret(vars, "REDMINE_API_KEY")?;
            let username = optional_nonblank(
                vars,
                "REDMINE_USERNAME",
                "a non-blank username without a colon or control characters",
            )?;
            let password = secret(vars, "REDMINE_PASSWORD")?;
            let credential = match (api_key, username, password) {
                (Some(key), None, None) => Credential::ApiKey(key),
                (None, Some(user), Some(pass)) => {
                    if user.contains(':') || user.chars().any(char::is_control) {
                        return Err(ConfigError::Invalid {
                            var: "REDMINE_USERNAME",
                            expected: "a non-blank username without a colon or control characters",
                            because: "HTTP Basic auth cannot carry such a username".to_string(),
                        });
                    }
                    Credential::Basic { user, pass }
                }
                (Some(_), _, _) => {
                    return Err(ConfigError::Conflict {
                        because: "both REDMINE_API_KEY(_FILE) and REDMINE_USERNAME/REDMINE_PASSWORD(_FILE) are set; use only one credential source"
                            .to_string(),
                    });
                }
                (None, Some(_), None) => {
                    return Err(ConfigError::Missing {
                        var: "REDMINE_PASSWORD",
                        because: "REDMINE_USERNAME is set, so legacy auth mode needs REDMINE_PASSWORD (or REDMINE_PASSWORD_FILE) to go with it",
                    });
                }
                (None, None, Some(_)) => {
                    return Err(ConfigError::Missing {
                        var: "REDMINE_USERNAME",
                        because: "REDMINE_PASSWORD is set, so legacy auth mode needs REDMINE_USERNAME to go with it",
                    });
                }
                (None, None, None) => {
                    return Err(ConfigError::Missing {
                        var: "REDMINE_API_KEY",
                        because: "legacy auth mode requires an API key (REDMINE_API_KEY or \
                                  REDMINE_API_KEY_FILE) or a \
                                  REDMINE_USERNAME/REDMINE_PASSWORD pair",
                    });
                }
            };
            Ok(AuthMode::Legacy { credential })
        }
        "legacy-per-user" => {
            if optional(vars, "REDMINE_PER_USER_TRUST_PROXY").as_deref() != Some("true") {
                return Err(ConfigError::Missing {
                    var: "REDMINE_PER_USER_TRUST_PROXY",
                    because: "legacy-per-user auth requires an explicit attestation that a TLS-terminating proxy is in front (set to \"true\")",
                });
            }
            if transport == TransportKind::Stdio {
                return Err(ConfigError::Conflict {
                    because: "legacy-per-user auth requires per-request headers, which the stdio transport does not have".to_string(),
                });
            }
            let audit_identity = optional_bool(vars, "REDMINE_PER_USER_AUDIT_IDENTITY", false)?;
            Ok(AuthMode::LegacyPerUser {
                trust: ProxyTrust(()),
                audit_identity,
            })
        }
        "oauth" => Ok(AuthMode::OAuth(parse_oauth_resource(
            vars, transport, read_only, plugins,
        )?)),
        "oauth-proxy" => {
            let mut resource = parse_oauth_resource(vars, transport, read_only, plugins)?;
            // P12: this server IS the authorization server in this mode, so
            // an explicit "redmine" is contradictory rather than something
            // to silently override.
            if optional(vars, "REDMINE_OAUTH_DISCOVERY_AS").as_deref() == Some("redmine") {
                return Err(ConfigError::Conflict {
                    because: "REDMINE_OAUTH_DISCOVERY_AS=redmine conflicts with oauth-proxy \
                              mode: this server is the authorization server in this mode, so \
                              its metadata document cannot name Redmine's endpoints instead"
                        .to_string(),
                });
            }
            resource.discovery_as = DiscoveryAs::SelfHosted;

            let (upstream_client_id, upstream_client_secret) =
                parse_upstream_client(vars, &resource)?;
            let redirects = parse_redirect_policy(vars)?;

            Ok(AuthMode::OAuthProxy(OAuthProxyConfig {
                resource,
                upstream_client_id,
                upstream_client_secret,
                redirects,
            }))
        }
        other => Err(ConfigError::Invalid {
            var: "REDMINE_AUTH_MODE",
            expected: "one of \"legacy\", \"legacy-per-user\", \"oauth\", \"oauth-proxy\"",
            because: format!("got {other:?}"),
        }),
    }
}

/// The `OAuthConfig` shared by `oauth` and `oauth-proxy` modes (C2): the
/// introspection credential, cache TTL, advertised scopes, and
/// scope-enforcement flag have exactly one parse path, so the two modes
/// cannot drift.
fn parse_oauth_resource(
    vars: &EnvMap,
    transport: TransportKind,
    read_only: bool,
    plugins: PluginFlags,
) -> Result<OAuthConfig, ConfigError> {
    let base_url = parse_oauth_base_url(vars)?;
    let introspect_client_id = required(
        vars,
        "REDMINE_INTROSPECT_CLIENT_ID",
        "oauth auth mode requires the OAuth client credentials used to introspect \
         bearer tokens",
    )?;
    let introspect_client_secret =
        secret(vars, "REDMINE_INTROSPECT_CLIENT_SECRET")?.ok_or(ConfigError::Missing {
            var: "REDMINE_INTROSPECT_CLIENT_SECRET",
            because: "oauth auth mode requires the OAuth client credentials used to \
                      introspect bearer tokens (REDMINE_INTROSPECT_CLIENT_SECRET or \
                      REDMINE_INTROSPECT_CLIENT_SECRET_FILE)",
        })?;
    if transport == TransportKind::Stdio {
        return Err(ConfigError::Conflict {
            because: "oauth auth requires per-request bearer tokens and a 401 challenge \
                      to discover them, neither of which the stdio transport has"
                .to_string(),
        });
    }
    let token_cache_ttl = parse_token_cache_ttl(vars)?;
    let discovery_as = parse_discovery_as(vars)?;
    let full_scopes = crate::policy::scopes::advertised(read_only, plugins.agile, plugins.tags);
    let scopes = parse_scopes(vars, full_scopes)?;
    let scope_enforcement = parse_scope_enforcement(vars)?;
    Ok(OAuthConfig {
        base_url,
        introspect_client_id,
        introspect_client_secret,
        token_cache_ttl,
        discovery_as,
        scopes,
        scope_enforcement,
    })
}

/// `REDMINE_OAUTH_CLIENT_ID`/`REDMINE_OAUTH_CLIENT_SECRET`(`_FILE`): the
/// upstream OAuth application `oauth-proxy` mode runs its own
/// authorization-code flow against. Defaults to `resource`'s introspection
/// client when neither is set; setting exactly one of the pair is a
/// `Conflict` rather than a silent partial fallback.
fn parse_upstream_client(
    vars: &EnvMap,
    resource: &OAuthConfig,
) -> Result<(String, SecretString), ConfigError> {
    let id = optional_nonblank(
        vars,
        "REDMINE_OAUTH_CLIENT_ID",
        "a non-blank OAuth client id",
    )?;
    let client_secret = secret(vars, "REDMINE_OAUTH_CLIENT_SECRET")?;
    match (id, client_secret) {
        (Some(id), Some(secret)) => Ok((id, secret)),
        (None, None) => Ok((
            resource.introspect_client_id.clone(),
            resource.introspect_client_secret.clone(),
        )),
        (Some(_), None) => Err(ConfigError::Conflict {
            because: "REDMINE_OAUTH_CLIENT_ID is set without REDMINE_OAUTH_CLIENT_SECRET (or \
                      _FILE); set both to use a dedicated upstream client, or neither to fall \
                      back to the introspection client"
                .to_string(),
        }),
        (None, Some(_)) => Err(ConfigError::Conflict {
            because: "REDMINE_OAUTH_CLIENT_SECRET (or _FILE) is set without \
                      REDMINE_OAUTH_CLIENT_ID; set both to use a dedicated upstream client, or \
                      neither to fall back to the introspection client"
                .to_string(),
        }),
    }
}

/// `REDMINE_MCP_ALLOWED_CLIENT_REDIRECT_URIS` (C3): unset/blank →
/// [`RedirectPolicy::Loopback`]; the literal `*` → [`RedirectPolicy::Any`]
/// (warned about, since it is a deliberate widening); otherwise a
/// comma/whitespace-separated list of patterns, each parsed by
/// [`RedirectPattern::parse`].
fn parse_redirect_policy(
    vars: &EnvMap,
) -> Result<crate::policy::redirect::RedirectPolicy, ConfigError> {
    use crate::policy::redirect::{RedirectPattern, RedirectPolicy};

    const VAR: &str = "REDMINE_MCP_ALLOWED_CLIENT_REDIRECT_URIS";
    let Some(raw) = optional(vars, VAR) else {
        return Ok(RedirectPolicy::Loopback);
    };
    if raw == "*" {
        tracing::warn!(
            "REDMINE_MCP_ALLOWED_CLIENT_REDIRECT_URIS=*: any https redirect URI (and http on a \
             loopback host) is accepted from any DCR client; only safe when every client that \
             can reach POST /register is already trusted"
        );
        return Ok(RedirectPolicy::Any);
    }
    let entries: Vec<&str> = raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect();
    if entries.is_empty() {
        return Err(ConfigError::Invalid {
            var: VAR,
            expected: "a comma/whitespace-separated list of scheme://host[:port]/path* \
                       patterns, or the literal \"*\"",
            because: "the value contains only separators and whitespace; unset the variable \
                      instead of setting it empty"
                .to_string(),
        });
    }
    let patterns = entries
        .into_iter()
        .map(|raw_pattern| {
            RedirectPattern::parse(raw_pattern).map_err(|because| ConfigError::Invalid {
                var: VAR,
                expected: "a comma/whitespace-separated list of scheme://host[:port]/path* \
                           patterns, or the literal \"*\"",
                because,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(RedirectPolicy::Patterns(patterns))
}

fn parse_schema_dialect(vars: &EnvMap) -> Result<SchemaDialect, ConfigError> {
    match optional(vars, "REDMINE_MCP_SCHEMA_DIALECT").as_deref() {
        None | Some("strict") => Ok(SchemaDialect::Strict),
        Some("portable") => Ok(SchemaDialect::Portable),
        Some(other) => Err(ConfigError::Invalid {
            var: "REDMINE_MCP_SCHEMA_DIALECT",
            expected: "one of \"strict\", \"portable\"",
            because: format!("got {other:?}"),
        }),
    }
}

fn parse_log_format(vars: &EnvMap) -> Result<LogFormat, ConfigError> {
    match optional(vars, "REDMINE_MCP_LOG_FORMAT").as_deref() {
        None => Ok(LogFormat::Text),
        Some(other) => LogFormat::parse(other).ok_or_else(|| ConfigError::Invalid {
            var: "REDMINE_MCP_LOG_FORMAT",
            expected: "one of \"text\", \"json\"",
            because: format!("got {other:?}"),
        }),
    }
}

fn parse_plugins(vars: &EnvMap) -> Result<PluginFlags, ConfigError> {
    Ok(PluginFlags {
        agile: optional_bool(vars, "REDMINE_AGILE_ENABLED", false)?,
        checklists: optional_bool(vars, "REDMINE_CHECKLISTS_ENABLED", false)?,
        products: optional_bool(vars, "REDMINE_PRODUCTS_ENABLED", false)?,
        crm: optional_bool(vars, "REDMINE_CRM_ENABLED", false)?,
        dmsf: optional_bool(vars, "REDMINE_DMSF_ENABLED", false)?,
        tags: optional_bool(vars, "REDMINE_TAGS_ENABLED", false)?,
    })
}

/// Parses a positive `usize` env var, rejecting `0` (which would make every
/// list tool return an empty collection — almost certainly a misconfiguration
/// rather than what the operator meant).
fn positive_usize(vars: &EnvMap, var: &'static str, default: usize) -> Result<usize, ConfigError> {
    let Some(raw) = optional(vars, var) else {
        return Ok(default);
    };
    let invalid = |because: String| ConfigError::Invalid {
        var,
        expected: "a positive integer",
        because,
    };
    let value: usize = raw
        .parse()
        .map_err(|_| invalid("the value could not be parsed as a number".to_string()))?;
    if value == 0 {
        return Err(invalid(
            "0 would make every list tool return an empty collection".to_string(),
        ));
    }
    Ok(value)
}

/// Parses a positive `u32` env var, rejecting `0`.
fn positive_u32(vars: &EnvMap, var: &'static str, default: u32) -> Result<u32, ConfigError> {
    let Some(raw) = optional(vars, var) else {
        return Ok(default);
    };
    let invalid = |because: String| ConfigError::Invalid {
        var,
        expected: "a positive integer",
        because,
    };
    let value: u32 = raw
        .parse()
        .map_err(|_| invalid("the value could not be parsed as a number".to_string()))?;
    if value == 0 {
        return Err(invalid("0 is not a usable value here".to_string()));
    }
    Ok(value)
}

/// RL2's per-class token-bucket settings, validated (`rps` > 0, `burst` >=
/// `rps`, `max_keys` >= 1) rather than left for `crate::ratelimit::Limiter`
/// to guess at a sane fallback.
fn parse_rate_limit(vars: &EnvMap) -> Result<RateLimitConfig, ConfigError> {
    let enabled = optional_bool(vars, "REDMINE_MCP_RATE_LIMIT_ENABLED", true)?;
    let standard_rps = positive_u32(vars, "REDMINE_MCP_RATE_LIMIT_RPS", DEFAULT_RATE_LIMIT_RPS)?;
    let standard_burst = positive_u32(
        vars,
        "REDMINE_MCP_RATE_LIMIT_BURST",
        DEFAULT_RATE_LIMIT_BURST,
    )?;
    let strict_rps = positive_u32(
        vars,
        "REDMINE_MCP_RATE_LIMIT_AUTH_RPS",
        DEFAULT_RATE_LIMIT_AUTH_RPS,
    )?;
    let strict_burst = positive_u32(
        vars,
        "REDMINE_MCP_RATE_LIMIT_AUTH_BURST",
        DEFAULT_RATE_LIMIT_AUTH_BURST,
    )?;
    let max_keys = positive_usize(
        vars,
        "REDMINE_MCP_RATE_LIMIT_MAX_KEYS",
        DEFAULT_RATE_LIMIT_MAX_KEYS,
    )?;

    if standard_burst < standard_rps {
        return Err(ConfigError::Invalid {
            var: "REDMINE_MCP_RATE_LIMIT_BURST",
            expected: "a value >= REDMINE_MCP_RATE_LIMIT_RPS",
            because: format!("{standard_burst} is less than the configured rps ({standard_rps})"),
        });
    }
    if strict_burst < strict_rps {
        return Err(ConfigError::Invalid {
            var: "REDMINE_MCP_RATE_LIMIT_AUTH_BURST",
            expected: "a value >= REDMINE_MCP_RATE_LIMIT_AUTH_RPS",
            because: format!("{strict_burst} is less than the configured rps ({strict_rps})"),
        });
    }

    Ok(RateLimitConfig {
        enabled,
        standard_rps,
        standard_burst,
        strict_rps,
        strict_burst,
        max_keys,
    })
}

const DEFAULT_ATTACHMENT_MAX_DOWNLOAD_BYTES: u64 = 200 * 1024 * 1024;
const DEFAULT_ATTACHMENT_STORE_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const DEFAULT_CLEANUP_INTERVAL_MINUTES: u64 = 15;
const DEFAULT_ATTACHMENT_EXPIRES_MINUTES: u64 = 60;

/// Parses a positive `u64` env var, rejecting `0`.
fn positive_u64(vars: &EnvMap, var: &'static str, default: u64) -> Result<u64, ConfigError> {
    let Some(raw) = optional(vars, var) else {
        return Ok(default);
    };
    let invalid = |because: String| ConfigError::Invalid {
        var,
        expected: "a positive integer",
        because,
    };
    let value: u64 = raw
        .parse()
        .map_err(|_| invalid("the value could not be parsed as a number".to_string()))?;
    if value == 0 {
        return Err(invalid("0 is not a usable value here".to_string()));
    }
    Ok(value)
}

fn parse_attachments_dir(vars: &EnvMap) -> Result<PathBuf, ConfigError> {
    // A whitespace-only path is a templating accident, not a
    // directory anyone meant to create (`optional_nonblank`).
    match optional_nonblank(vars, "ATTACHMENTS_DIR", "a directory path")? {
        None => Ok(std::env::temp_dir().join("ruprogress-mcp-attachments")),
        Some(raw) => Ok(PathBuf::from(raw)),
    }
}

/// `REDMINE_MCP_UPLOAD_FILE_ROOTS`: a csv of absolute directory paths.
/// Relative paths are rejected outright — a prefix check against a relative
/// root is meaningless once the caller's cwd is anything but the one the
/// operator had in mind.
fn parse_upload_file_roots(vars: &EnvMap) -> Result<Vec<PathBuf>, ConfigError> {
    const VAR: &str = "REDMINE_MCP_UPLOAD_FILE_ROOTS";
    let Some(entries) = parse_csv(vars, VAR)? else {
        return Ok(Vec::new());
    };
    entries
        .into_iter()
        .map(|raw| {
            let path = PathBuf::from(&raw);
            if path.is_absolute() {
                Ok(path)
            } else {
                Err(ConfigError::Invalid {
                    var: VAR,
                    expected: "a comma-separated list of absolute directory paths",
                    because: format!("{raw:?} is not an absolute path"),
                })
            }
        })
        .collect()
}

/// Rejects embedded credentials in a config URL: each side alone is
/// userinfo too (a username with no password, a password with an empty
/// username).
fn reject_userinfo(
    url: &Url,
    raw: &str,
    var: &'static str,
    because: &str,
) -> Result<(), ConfigError> {
    // The raw authority check also catches empty userinfo
    // (`https://@host`), which URL parsing normalises away.
    let authority = raw
        .split_once("://")
        .map_or(raw, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.contains('@') || !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::Invalid {
            var,
            expected: "a URL without embedded credentials",
            because: because.to_string(),
        });
    }
    Ok(())
}

/// Rejects a query string or fragment in a config URL that is emitted
/// to clients: either can carry a secret and is never meaningful there.
fn reject_query_fragment(url: &Url, var: &'static str) -> Result<(), ConfigError> {
    if url.query().is_some() {
        return Err(ConfigError::Invalid {
            var,
            expected: "a URL without a query string",
            because: "the URL contains a query string".to_string(),
        });
    }
    if url.fragment().is_some() {
        return Err(ConfigError::Invalid {
            var,
            expected: "a URL without a fragment",
            because: "the URL contains a fragment".to_string(),
        });
    }
    Ok(())
}

/// Rejects a config URL whose host is not a valid hostname or whose
/// present port is empty, malformed, or zero: the value is stored,
/// logged, and emitted to clients, so a sub-delim host suffix must
/// not launder a secret into it, and a present-but-empty port (which
/// URL parsing normalises to unspecified) must not slip through.
/// `raw` is the unparsed value; userinfo is already rejected by the
/// caller, so its authority carries no credentials.
fn reject_bad_url_host(url: &Url, raw: &str, var: &'static str) -> Result<(), ConfigError> {
    if !url.host_str().is_some_and(is_valid_hostname) {
        return Err(ConfigError::Invalid {
            var,
            expected: "a URL with a valid hostname",
            because: "the URL host is not a valid hostname".to_string(),
        });
    }
    let authority = raw
        .split_once("://")
        .map_or(raw, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if raw_port(authority).is_some_and(|port| !is_valid_port(port)) {
        return Err(ConfigError::Invalid {
            var,
            expected: "a URL with a valid hostname and a non-zero port",
            because: "the URL port is empty, malformed, or zero".to_string(),
        });
    }
    Ok(())
}

fn parse_public_url_rewrite(vars: &EnvMap) -> Result<Option<Url>, ConfigError> {
    const VAR: &str = "REDMINE_PUBLIC_URL";
    let Some(raw) = optional(vars, VAR) else {
        return Ok(None);
    };
    let url: Url = raw.parse().map_err(|_| ConfigError::Invalid {
        var: VAR,
        expected: "a valid http(s) URL",
        because: "the value could not be parsed as a URL".to_string(),
    })?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(ConfigError::Invalid {
            var: VAR,
            expected: "an http or https URL",
            because: format!("scheme {:?} is not http/https", url.scheme()),
        });
    }
    reject_userinfo(&url, &raw, VAR, "the URL contains userinfo")?;
    reject_query_fragment(&url, VAR)?;
    reject_bad_url_host(&url, &raw, VAR)?;
    Ok(Some(url))
}

fn parse_attachments(vars: &EnvMap) -> Result<AttachmentConfig, ConfigError> {
    let max_download_bytes = positive_u64(
        vars,
        "ATTACHMENT_MAX_DOWNLOAD_BYTES",
        DEFAULT_ATTACHMENT_MAX_DOWNLOAD_BYTES,
    )?;
    let store_max_bytes = positive_u64(
        vars,
        "ATTACHMENT_STORE_MAX_BYTES",
        DEFAULT_ATTACHMENT_STORE_MAX_BYTES,
    )?;
    // A store cap smaller than the per-file cap means no download could
    // ever succeed — a misconfiguration to catch at boot, not a capacity
    // condition to discover on a client's first request.
    if store_max_bytes < max_download_bytes {
        return Err(ConfigError::Conflict {
            because: format!(
                "ATTACHMENT_STORE_MAX_BYTES ({store_max_bytes}) is smaller than \
                 ATTACHMENT_MAX_DOWNLOAD_BYTES ({max_download_bytes}); no single download could \
                 ever fit"
            ),
        });
    }
    let cleanup_interval_minutes = positive_u64(
        vars,
        "CLEANUP_INTERVAL_MINUTES",
        DEFAULT_CLEANUP_INTERVAL_MINUTES,
    )?;
    let expires_minutes = positive_u64(
        vars,
        "ATTACHMENT_EXPIRES_MINUTES",
        DEFAULT_ATTACHMENT_EXPIRES_MINUTES,
    )?;
    Ok(AttachmentConfig {
        dir: parse_attachments_dir(vars)?,
        max_download_bytes,
        store_max_bytes,
        auto_cleanup_enabled: optional_bool(vars, "AUTO_CLEANUP_ENABLED", true)?,
        cleanup_interval: Duration::from_secs(cleanup_interval_minutes.saturating_mul(60)),
        expires_after: Duration::from_secs(expires_minutes.saturating_mul(60)),
        upload_file_roots: parse_upload_file_roots(vars)?,
        expose_admin_tools: optional_bool(vars, "REDMINE_MCP_EXPOSE_ADMIN_TOOLS", false)?,
        public_url_rewrite: parse_public_url_rewrite(vars)?,
    })
}

/// Every variable name this server recognises: the full set
/// `docs/configuration.md` and `.env.example` document. A name set to an
/// empty value is treated as unset everywhere (see [`optional`]), so it
/// warns here rather than silently taking the default; a name that
/// cannot take effect in the resolved auth mode / transport warns as
/// unused. Together with the parse paths, that is what makes
/// "recognised" never mean "silently accepted with no effect".
const RECOGNISED_VARS: &[&str] = &[
    "REDMINE_URL",
    "REDMINE_AUTH_MODE",
    "REDMINE_API_KEY",
    "REDMINE_API_KEY_FILE",
    "REDMINE_USERNAME",
    "REDMINE_PASSWORD",
    "REDMINE_PASSWORD_FILE",
    "REDMINE_PER_USER_TRUST_PROXY",
    "REDMINE_PER_USER_AUDIT_IDENTITY",
    "REDMINE_MCP_BASE_URL",
    "REDMINE_INTROSPECT_CLIENT_ID",
    "REDMINE_INTROSPECT_CLIENT_SECRET",
    "REDMINE_INTROSPECT_CLIENT_SECRET_FILE",
    "REDMINE_OAUTH_TOKEN_CACHE_TTL_SECONDS",
    "REDMINE_OAUTH_DISCOVERY_AS",
    "REDMINE_MCP_SCOPES",
    "REDMINE_OAUTH_SCOPE_ENFORCEMENT",
    "REDMINE_OAUTH_CLIENT_ID",
    "REDMINE_OAUTH_CLIENT_SECRET",
    "REDMINE_OAUTH_CLIENT_SECRET_FILE",
    "REDMINE_MCP_ALLOWED_CLIENT_REDIRECT_URIS",
    "REDMINE_MCP_JWT_SIGNING_KEY",
    "REDMINE_MCP_JWT_SIGNING_KEY_FILE",
    "REDMINE_VERSION",
    "REDMINE_SSL_VERIFY",
    "REDMINE_SSL_CERT",
    "REDMINE_SSL_CLIENT_CERT",
    "FASTMCP_HOME",
    "REDMINE_MCP_READ_ONLY",
    "REDMINE_MCP_MAX_RESPONSE_ITEMS",
    "REDMINE_MCP_MAX_RESPONSE_BYTES",
    "REDMINE_MCP_SCHEMA_DIALECT",
    "REDMINE_AGILE_ENABLED",
    "REDMINE_CHECKLISTS_ENABLED",
    "REDMINE_PRODUCTS_ENABLED",
    "REDMINE_CRM_ENABLED",
    "REDMINE_DMSF_ENABLED",
    "REDMINE_TAGS_ENABLED",
    "REDMINE_AUTOFILL_REQUIRED_CUSTOM_FIELDS",
    "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS",
    "REDMINE_MCP_LOG_FORMAT",
    "SERVER_HOST",
    "SERVER_PORT",
    "PUBLIC_HOST",
    "PUBLIC_PORT",
    "PUBLIC_SCHEME",
    "REDMINE_MCP_ALLOW_UNAUTHENTICATED_NETWORK",
    "FASTMCP_STREAMABLE_HTTP_PATH",
    "REDMINE_MCP_ALLOWED_HOSTS",
    "REDMINE_MCP_ALLOWED_ORIGINS",
    "REDMINE_MCP_MAX_REQUEST_BODY_BYTES",
    "HEALTH_INTROSPECTION_TTL_SECONDS",
    "REDMINE_MCP_RATE_LIMIT_ENABLED",
    "REDMINE_MCP_RATE_LIMIT_RPS",
    "REDMINE_MCP_RATE_LIMIT_BURST",
    "REDMINE_MCP_RATE_LIMIT_AUTH_RPS",
    "REDMINE_MCP_RATE_LIMIT_AUTH_BURST",
    "REDMINE_MCP_RATE_LIMIT_MAX_KEYS",
    "ATTACHMENTS_DIR",
    "ATTACHMENT_MAX_DOWNLOAD_BYTES",
    "ATTACHMENT_STORE_MAX_BYTES",
    "AUTO_CLEANUP_ENABLED",
    "CLEANUP_INTERVAL_MINUTES",
    "ATTACHMENT_EXPIRES_MINUTES",
    "REDMINE_MCP_UPLOAD_FILE_ROOTS",
    "REDMINE_MCP_EXPOSE_ADMIN_TOOLS",
    "REDMINE_PUBLIC_URL",
];

/// Recognised names that have no effect in the resolved configuration
/// warn at startup instead of being silently accepted: an operator who
/// set one reasonably believes it is in force. Presence is checked
/// without reading any secret file the name points at, and an empty
/// value still counts as set — empty is how a templated deployment
/// most often leaves a name behind.
const FASTMCP_HOME_VARS: &[&str] = &["FASTMCP_HOME"];

const JWT_SIGNING_KEY_VARS: &[&str] = &[
    "REDMINE_MCP_JWT_SIGNING_KEY",
    "REDMINE_MCP_JWT_SIGNING_KEY_FILE",
];

const LEGACY_CREDENTIAL_VARS: &[&str] = &[
    "REDMINE_API_KEY",
    "REDMINE_API_KEY_FILE",
    "REDMINE_USERNAME",
    "REDMINE_PASSWORD",
    "REDMINE_PASSWORD_FILE",
];

const PER_USER_VARS: &[&str] = &[
    "REDMINE_PER_USER_TRUST_PROXY",
    "REDMINE_PER_USER_AUDIT_IDENTITY",
];

const OAUTH_VARS: &[&str] = &[
    "REDMINE_MCP_BASE_URL",
    "REDMINE_INTROSPECT_CLIENT_ID",
    "REDMINE_INTROSPECT_CLIENT_SECRET",
    "REDMINE_INTROSPECT_CLIENT_SECRET_FILE",
    "REDMINE_OAUTH_TOKEN_CACHE_TTL_SECONDS",
    "REDMINE_OAUTH_DISCOVERY_AS",
    "REDMINE_MCP_SCOPES",
    "REDMINE_OAUTH_SCOPE_ENFORCEMENT",
];

const OAUTH_PROXY_VARS: &[&str] = &[
    "REDMINE_OAUTH_CLIENT_ID",
    "REDMINE_OAUTH_CLIENT_SECRET",
    "REDMINE_OAUTH_CLIENT_SECRET_FILE",
    "REDMINE_MCP_ALLOWED_CLIENT_REDIRECT_URIS",
];

const HTTP_TRANSPORT_VARS: &[&str] = &[
    "SERVER_HOST",
    "SERVER_PORT",
    "PUBLIC_HOST",
    "PUBLIC_PORT",
    "PUBLIC_SCHEME",
    "FASTMCP_STREAMABLE_HTTP_PATH",
    "REDMINE_MCP_ALLOWED_HOSTS",
    "REDMINE_MCP_ALLOWED_ORIGINS",
    "REDMINE_MCP_MAX_REQUEST_BODY_BYTES",
    "HEALTH_INTROSPECTION_TTL_SECONDS",
    "REDMINE_MCP_RATE_LIMIT_ENABLED",
    "REDMINE_MCP_RATE_LIMIT_RPS",
    "REDMINE_MCP_RATE_LIMIT_BURST",
    "REDMINE_MCP_RATE_LIMIT_AUTH_RPS",
    "REDMINE_MCP_RATE_LIMIT_AUTH_BURST",
    "REDMINE_MCP_RATE_LIMIT_MAX_KEYS",
];

const RATE_LIMIT_PARAM_VARS: &[&str] = &[
    "REDMINE_MCP_RATE_LIMIT_RPS",
    "REDMINE_MCP_RATE_LIMIT_BURST",
    "REDMINE_MCP_RATE_LIMIT_AUTH_RPS",
    "REDMINE_MCP_RATE_LIMIT_AUTH_BURST",
    "REDMINE_MCP_RATE_LIMIT_MAX_KEYS",
];

const RATE_LIMIT_AUTH_VARS: &[&str] = &[
    "REDMINE_MCP_RATE_LIMIT_AUTH_RPS",
    "REDMINE_MCP_RATE_LIMIT_AUTH_BURST",
];

const CLEANUP_INTERVAL_VARS: &[&str] = &["CLEANUP_INTERVAL_MINUTES"];

/// Names whose only consumers are write tools `REDMINE_MCP_READ_ONLY`
/// removes from the router (`upload_file`, `create_redmine_issue`,
/// `update_redmine_issue`).
const READ_ONLY_UNUSED_VARS: &[&str] = &[
    "REDMINE_MCP_UPLOAD_FILE_ROOTS",
    "REDMINE_AUTOFILL_REQUIRED_CUSTOM_FIELDS",
    "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS",
];

const CUSTOM_FIELD_DEFAULTS_VARS: &[&str] = &["REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS"];

const PUBLIC_QUALIFIER_VARS: &[&str] = &["PUBLIC_PORT", "PUBLIC_SCHEME"];

const ALLOW_UNAUTHENTICATED_VARS: &[&str] = &["REDMINE_MCP_ALLOW_UNAUTHENTICATED_NETWORK"];

/// Recognised names set to an empty value: treated as unset
/// everywhere, so each warns naming itself instead of silently taking
/// its default. Emitted before any parsing in `Config::from_map`, so
/// the name is still reported when a later parse failure (for example
/// an empty `REDMINE_AUTH_MODE` defaulting to legacy, which then
/// refuses for want of a legacy credential) stops the boot.
fn empty_value_warnings(vars: &EnvMap) -> Vec<String> {
    RECOGNISED_VARS
        .iter()
        .filter(|name| vars.get(**name).is_some_and(String::is_empty))
        .map(|name| format!("{name} is set but empty; it is treated as unset"))
        .collect()
}

/// (names, in-force condition, why they are inert when it fails) for
/// every gated recognised name: auth-mode, transport, and
/// boolean-switch gating in one table, so a new gate is one row.
#[allow(
    clippy::too_many_arguments,
    reason = "the resolved configuration facts the gate table reads"
)]
fn gated_unused_names(
    vars: &EnvMap,
    auth: &AuthMode,
    transport: &TransportConfig,
    read_only: bool,
    attachments: &AttachmentConfig,
    custom_fields: &CustomFieldConfig,
) -> Vec<(&'static [&'static str], bool, &'static str)> {
    let legacy = matches!(auth, AuthMode::Legacy { .. });
    let per_user = matches!(auth, AuthMode::LegacyPerUser { .. });
    let oauth = matches!(auth, AuthMode::OAuth(_) | AuthMode::OAuthProxy(_));
    let proxy = matches!(auth, AuthMode::OAuthProxy(_));
    let http = transport.as_http();
    // (names, in-force condition, why they are inert when it fails)
    vec![
        (
            FASTMCP_HOME_VARS,
            false,
            "this server keeps no state directory (oauth-proxy registrations and tokens are \
             in-memory only and do not survive a restart)",
        ),
        (
            JWT_SIGNING_KEY_VARS,
            false,
            "oauth-proxy mode issues opaque reference tokens, never signed JWTs",
        ),
        (
            LEGACY_CREDENTIAL_VARS,
            legacy,
            "outside legacy auth mode each request carries its own credential",
        ),
        (
            PER_USER_VARS,
            per_user,
            "it only takes effect in legacy-per-user auth mode",
        ),
        (
            OAUTH_VARS,
            oauth,
            "it only takes effect in oauth and oauth-proxy auth modes",
        ),
        (
            OAUTH_PROXY_VARS,
            proxy,
            "it only takes effect in oauth-proxy auth mode",
        ),
        (
            HTTP_TRANSPORT_VARS,
            http.is_some(),
            "it only takes effect on the http transport",
        ),
        (
            RATE_LIMIT_PARAM_VARS,
            // On stdio the HTTP-transport entry above already names
            // these; here only the limiter-disabled shape is inert.
            http.is_none_or(|h| h.rate_limit.enabled),
            "REDMINE_MCP_RATE_LIMIT_ENABLED=false constructs no limiter, so the rate-limit \
             parameters have no effect",
        ),
        (
            RATE_LIMIT_AUTH_VARS,
            proxy,
            "the strict rate-limit class only guards the oauth-proxy endpoints",
        ),
        (
            CLEANUP_INTERVAL_VARS,
            attachments.auto_cleanup_enabled,
            "AUTO_CLEANUP_ENABLED=false runs no attachment sweeper, so the cleanup interval \
             has no effect",
        ),
        (
            READ_ONLY_UNUSED_VARS,
            !read_only,
            "REDMINE_MCP_READ_ONLY=true removes the write tools that read it",
        ),
        (
            CUSTOM_FIELD_DEFAULTS_VARS,
            custom_fields.autofill_required,
            "REDMINE_AUTOFILL_REQUIRED_CUSTOM_FIELDS is not true; the configured defaults \
             will never be used",
        ),
        (
            PUBLIC_QUALIFIER_VARS,
            optional(vars, "PUBLIC_HOST").is_some(),
            "it only qualifies PUBLIC_HOST, which is not set",
        ),
        (
            ALLOW_UNAUTHENTICATED_VARS,
            legacy && http.is_some_and(|h| !h.bind.ip().is_loopback()),
            "it only takes effect for legacy auth mode on a non-loopback http bind",
        ),
    ]
}

fn recognised_but_unused_warnings(
    vars: &EnvMap,
    auth: &AuthMode,
    transport: &TransportConfig,
    read_only: bool,
    attachments: &AttachmentConfig,
    custom_fields: &CustomFieldConfig,
) -> Vec<String> {
    let oauth = matches!(auth, AuthMode::OAuth(_) | AuthMode::OAuthProxy(_));
    let gated = gated_unused_names(vars, auth, transport, read_only, attachments, custom_fields);

    let mut warned: Vec<&str> = Vec::new();
    let mut warnings = Vec::new();
    for (names, in_force, why) in &gated {
        if *in_force {
            continue;
        }
        for name in *names {
            // An empty value already warned as empty before parsing
            // (see `empty_value_warnings`); one warning per name.
            let set_non_empty = vars.get(*name).is_some_and(|v| !v.is_empty());
            if set_non_empty && !warned.contains(name) {
                warned.push(name);
                warnings.push(format!("{name} is set but unused: {why}"));
            }
        }
    }
    // A blank (whitespace-only) scope list narrows nothing: the full
    // advertised set applies, which must not pass silently. Outside
    // the oauth modes the gated entry above already named it unused.
    if oauth
        && vars
            .get("REDMINE_MCP_SCOPES")
            .is_some_and(|v| !v.is_empty() && v.trim().is_empty())
    {
        warnings.push(
            "REDMINE_MCP_SCOPES is set but blank; the full advertised scope set applies"
                .to_string(),
        );
    }
    warnings
}

/// The credential an `http` `REDMINE_URL` sends unencrypted, per auth
/// mode: every mode sends one, only which differs.
fn http_credential_warning(auth: &AuthMode) -> &'static str {
    match auth {
        AuthMode::Legacy { .. } => {
            "REDMINE_URL is http: the legacy credential (API key or username/password) is sent to Redmine unencrypted"
        }
        AuthMode::LegacyPerUser { .. } => {
            "REDMINE_URL is http: each request's per-user API key is forwarded to Redmine unencrypted"
        }
        AuthMode::OAuth(_) => {
            "REDMINE_URL is http: the introspection client secret and each request's bearer token are sent to Redmine unencrypted"
        }
        AuthMode::OAuthProxy(_) => {
            "REDMINE_URL is http: the introspection and upstream client secrets, authorization codes, and each request's bearer token are sent to Redmine unencrypted"
        }
    }
}

impl Config {
    /// Validate and build a `Config` from an injected env-var map. `kind`
    /// comes from the CLI (`--transport`) rather than `vars`; the transport's
    /// own settings are then parsed out of `vars`, and auth-mode validation
    /// consults the kind (`legacy-per-user` is incompatible with `stdio`).
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] describing exactly which variable is
    /// missing, invalid, or conflicting.
    pub fn from_map(vars: &EnvMap, kind: TransportKind) -> Result<Self, ConfigError> {
        // Before any parsing, so an empty recognised name is reported
        // even when parsing then refuses to boot.
        for warning in empty_value_warnings(vars) {
            tracing::warn!("{warning}");
        }
        let redmine = parse_redmine(vars)?;
        // Parsed ahead of `auth`: the oauth arm's scope-catalogue gating
        // (D2) needs both already resolved.
        let read_only = optional_bool(vars, "REDMINE_MCP_READ_ONLY", false)?;
        let plugins = parse_plugins(vars)?;
        let auth = parse_auth(vars, kind, read_only, plugins)?;
        let transport = match kind {
            TransportKind::Stdio => TransportConfig::Stdio,
            TransportKind::Http => TransportConfig::Http(Box::new(parse_http(vars)?)),
        };
        let attachments = parse_attachments(vars)?;
        let custom_fields = parse_custom_fields(vars)?;
        for warning in recognised_but_unused_warnings(
            vars,
            &auth,
            &transport,
            read_only,
            &attachments,
            &custom_fields,
        ) {
            tracing::warn!("{warning}");
        }
        if redmine.url.scheme() == "http" {
            tracing::warn!("{}", http_credential_warning(&auth));
        }
        if let (TransportConfig::Http(http), AuthMode::Legacy { .. }) = (&transport, &auth)
            && !http.bind.ip().is_loopback()
        {
            if optional(vars, "REDMINE_MCP_ALLOW_UNAUTHENTICATED_NETWORK").as_deref()
                != Some("true")
            {
                return Err(ConfigError::Missing {
                    var: "REDMINE_MCP_ALLOW_UNAUTHENTICATED_NETWORK",
                    because: "legacy auth mode authenticates this server to Redmine with a \
                              single shared API key, not the caller to this server: anyone who \
                              can reach a non-loopback bind acts as that Redmine account. Bind \
                              loopback instead, put an authenticating proxy in front, switch to \
                              legacy-per-user/oauth/oauth-proxy, or set this variable to \
                              \"true\" to accept the risk",
                });
            }
            tracing::warn!(
                bind = %http.bind,
                "serving on a non-loopback address with a single shared Redmine API key: every \
                 client that can reach this port acts as that Redmine account"
            );
        }

        if matches!(auth, AuthMode::LegacyPerUser { .. }) {
            tracing::warn!(
                "legacy-per-user auth mode trusts that a TLS-terminating proxy sits in front of \
                 this server and does not forward a client-supplied X-Forwarded-Proto; \
                 REDMINE_PER_USER_TRUST_PROXY=true is the operator's attestation of that and is \
                 not something this process can verify"
            );
        }

        Ok(Self {
            redmine,
            auth,
            transport,
            read_only,
            plugins,
            attachments,
            max_response_items: positive_usize(
                vars,
                "REDMINE_MCP_MAX_RESPONSE_ITEMS",
                DEFAULT_MAX_RESPONSE_ITEMS,
            )?,
            max_response_bytes: positive_usize(
                vars,
                "REDMINE_MCP_MAX_RESPONSE_BYTES",
                DEFAULT_MAX_RESPONSE_BYTES,
            )?,
            schema_dialect: parse_schema_dialect(vars)?,
            custom_fields,
            log_format: parse_log_format(vars)?,
        })
    }

    /// `from_map(std::env::vars().collect(), TransportKind::Stdio)`.
    ///
    /// # Errors
    ///
    /// See [`Config::from_map`].
    pub fn from_env() -> Result<Self, ConfigError> {
        let vars: EnvMap = std::env::vars().collect();
        Self::from_map(&vars, TransportKind::Stdio)
    }

    pub(crate) fn auth_mode_label(&self) -> &'static str {
        match &self.auth {
            AuthMode::Legacy { .. } => "legacy",
            AuthMode::LegacyPerUser { .. } => "legacy-per-user",
            AuthMode::OAuth(_) => "oauth",
            AuthMode::OAuthProxy(_) => "oauth-proxy",
        }
    }

    /// The shared `OAuthConfig` (introspection credential, cache TTL,
    /// advertised scopes, scope-enforcement flag) underlying whichever auth
    /// mode owns one. `None` in `legacy`/`legacy-per-user`, which have no
    /// bearer-token verifier to speak of.
    ///
    /// The one place every call site that needs "am I in a bearer-token
    /// auth mode, and if so what is its resource config" asks the question,
    /// instead of matching on `AuthMode` (and risking an `unreachable!()`)
    /// at each use.
    pub(crate) fn oauth_resource(&self) -> Option<&OAuthConfig> {
        match &self.auth {
            AuthMode::OAuth(oauth) => Some(oauth),
            AuthMode::OAuthProxy(proxy) => Some(&proxy.resource),
            AuthMode::Legacy { .. } | AuthMode::LegacyPerUser { .. } => None,
        }
    }

    /// The warning for a declared `REDMINE_VERSION` below its series' safe
    /// patch level; `None` when undeclared or safe.
    #[must_use]
    pub fn redmine_version_advisory(&self) -> Option<String> {
        let version = self.redmine.version?;
        version.advisory().map(|advice| {
            format!("declared Redmine {version} is below the minimum safe patch level: {advice}")
        })
    }

    pub(crate) fn schema_dialect_label(&self) -> &'static str {
        match self.schema_dialect {
            SchemaDialect::Strict => "strict",
            SchemaDialect::Portable => "portable",
        }
    }

    pub(crate) fn plugin_flags_json(&self) -> serde_json::Value {
        json!({
            "agile": self.plugins.agile,
            "checklists": self.plugins.checklists,
            "products": self.plugins.products,
            "crm": self.plugins.crm,
            "dmsf": self.plugins.dmsf,
            "tags": self.plugins.tags,
        })
    }

    /// A JSON summary safe to print (`--print-config`) or log: includes the
    /// Redmine host, the bind address, and the auth mode for operator
    /// debugging, but never a credential.
    ///
    /// This is the widest of three redaction surfaces, and they are
    /// deliberately different rather than accidentally divergent:
    ///
    /// - `redacted_summary` (here) — operator-invoked and local, so internal
    ///   topology is fine; secrets are not.
    /// - `get_mcp_server_info` — reaches a language model, so it omits the
    ///   Redmine host and the bind address on top of the secrets.
    /// - `/readyz` — unauthenticated, so it carries readiness facts only and
    ///   no configuration at all.
    #[must_use]
    pub fn redacted_summary(&self) -> serde_json::Value {
        let transport = match &self.transport {
            TransportConfig::Stdio => json!({ "kind": "stdio" }),
            TransportConfig::Http(http) => json!({
                "kind": "http",
                "bind": http.bind.to_string(),
                "mcp_path": http.mcp_path,
            }),
        };
        let oauth = match &self.auth {
            AuthMode::OAuth(cfg) => Some(json!({
                "base_url": cfg.base_url.as_str(),
                "introspect_client_id": cfg.introspect_client_id,
                "token_cache_ttl_seconds": cfg.token_cache_ttl.as_secs(),
                "discovery_as": cfg.discovery_as.label(),
                "scopes": cfg.scopes,
                "scope_enforcement": cfg.scope_enforcement,
            })),
            AuthMode::OAuthProxy(cfg) => Some(json!({
                "base_url": cfg.resource.base_url.as_str(),
                "introspect_client_id": cfg.resource.introspect_client_id,
                "token_cache_ttl_seconds": cfg.resource.token_cache_ttl.as_secs(),
                "discovery_as": cfg.resource.discovery_as.label(),
                "scopes": cfg.resource.scopes,
                "scope_enforcement": cfg.resource.scope_enforcement,
                "upstream_client_id": cfg.upstream_client_id,
                "redirect_policy": cfg.redirects.summary_label(),
            })),
            AuthMode::Legacy { .. } | AuthMode::LegacyPerUser { .. } => None,
        };
        json!({
            "redmine": {
                "url_host": self.redmine.url.host_str(),
                "ssl_verify": self.redmine.ssl_verify,
                "ssl_cert_configured": self.redmine.ssl_cert_pem.is_some(),
                "ssl_client_cert_configured": self.redmine.ssl_client_cert_pem.is_some(),
            },
            "legacy_credential": match &self.auth {
                AuthMode::Legacy { credential } => Some(match credential {
                    Credential::ApiKey(_) => "api_key",
                    Credential::Basic { .. } => "username_password",
                    Credential::Bearer(_) => "bearer",
                }),
                _ => None,
            },
            "redmine_version": self.redmine.version.map(|v| v.to_string()),
            "auth_mode": self.auth_mode_label(),
            "oauth": oauth,
            "transport": transport,
            "read_only_mode": self.read_only,
            "plugin_flags": self.plugin_flags_json(),
            "schema_dialect": self.schema_dialect_label(),
            "log_format": self.log_format.label(),
            "autofill_required_custom_fields": self.custom_fields.autofill_required,
            "required_custom_field_defaults_count": self.custom_fields.defaults.len(),
        })
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> EnvMap {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    /// Run `f` under a WARN-level subscriber and return its result plus
    /// everything it logged.
    fn capture_warnings<T>(f: impl FnOnce() -> T) -> (T, String) {
        #[derive(Clone, Default)]
        struct SharedBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
            type Writer = Self;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let buf = SharedBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_max_level(tracing::Level::WARN)
            .without_time()
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        let result = f();
        drop(guard);
        let captured = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        (result, captured)
    }

    /// The recognised-but-unused warnings for a config that parses,
    /// joined for substring assertions. Pure-message assertions, not
    /// tracing capture: callsite interest is process-global, so
    /// captured warnings race under parallel tests.
    fn unused_warnings(vars: &EnvMap, kind: TransportKind) -> String {
        let config = Config::from_map(vars, kind).expect("should be valid");
        let mut warnings = empty_value_warnings(vars);
        warnings.extend(recognised_but_unused_warnings(
            vars,
            &config.auth,
            &config.transport,
            config.read_only,
            &config.attachments,
            &config.custom_fields,
        ));
        warnings.join("\n")
    }

    fn valid_legacy() -> EnvMap {
        map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_API_KEY", "test-key"),
        ])
    }

    #[test]
    fn redmine_url_missing_is_missing() {
        let vars = map(&[("REDMINE_API_KEY", "k")]);
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing {
                var: "REDMINE_URL",
                ..
            }
        ));
    }

    #[test]
    fn redmine_url_without_scheme_is_invalid() {
        let vars = map(&[("REDMINE_URL", "not a url"), ("REDMINE_API_KEY", "k")]);
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_URL",
                ..
            }
        ));
    }

    #[test]
    fn redmine_url_with_non_http_scheme_is_invalid() {
        let vars = map(&[
            ("REDMINE_URL", "ftp://example.com"),
            ("REDMINE_API_KEY", "k"),
        ]);
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_URL",
                ..
            }
        ));
    }

    #[test]
    fn redmine_url_with_userinfo_is_invalid() {
        for url in [
            "https://user:pass@example.com",
            "https://user@example.com",
            "https://:pass@example.com",
            "https://@example.com",
        ] {
            let vars = map(&[("REDMINE_URL", url), ("REDMINE_API_KEY", "k")]);
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_URL",
                        ..
                    }
                ),
                "{url} must be rejected"
            );
        }
    }

    #[test]
    fn legacy_without_api_key_is_missing() {
        let vars = map(&[("REDMINE_URL", "https://redmine.example.com")]);
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing {
                var: "REDMINE_API_KEY",
                ..
            }
        ));
    }

    #[test]
    fn both_api_key_and_api_key_file_is_conflict() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_API_KEY_FILE".to_string(),
            "/tmp/whatever".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));
    }

    #[test]
    fn legacy_per_user_without_trust_proxy_is_missing() {
        let vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_AUTH_MODE", "legacy-per-user"),
        ]);
        // Trust-proxy is checked before the transport conflict, so this
        // reports Missing even on the only transport implemented so far (stdio).
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing {
                var: "REDMINE_PER_USER_TRUST_PROXY",
                ..
            }
        ));
    }

    #[test]
    fn legacy_per_user_with_stdio_transport_is_conflict() {
        let vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_AUTH_MODE", "legacy-per-user"),
            ("REDMINE_PER_USER_TRUST_PROXY", "true"),
        ]);
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));
    }

    fn valid_oauth() -> EnvMap {
        map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_AUTH_MODE", "oauth"),
            ("REDMINE_MCP_BASE_URL", "http://localhost:3040"),
            ("REDMINE_INTROSPECT_CLIENT_ID", "introspect-client"),
            ("REDMINE_INTROSPECT_CLIENT_SECRET", "introspect-secret"),
        ])
    }

    #[test]
    fn oauth_without_base_url_is_missing() {
        let vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_AUTH_MODE", "oauth"),
        ]);
        // Base-url is checked before the introspection credentials and the
        // transport conflict, so this reports Missing even on stdio.
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing {
                var: "REDMINE_MCP_BASE_URL",
                ..
            }
        ));
    }

    #[test]
    fn oauth_with_valid_config_succeeds_on_http() {
        let config =
            Config::from_map(&valid_oauth(), TransportKind::Http).expect("should be valid");
        assert!(matches!(config.auth, AuthMode::OAuth(_)));
    }

    #[test]
    fn oauth_without_introspect_client_id_is_missing() {
        let mut vars = valid_oauth();
        vars.remove("REDMINE_INTROSPECT_CLIENT_ID");
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing {
                var: "REDMINE_INTROSPECT_CLIENT_ID",
                ..
            }
        ));
    }

    #[test]
    fn oauth_without_introspect_client_secret_is_missing() {
        let mut vars = valid_oauth();
        vars.remove("REDMINE_INTROSPECT_CLIENT_SECRET");
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing {
                var: "REDMINE_INTROSPECT_CLIENT_SECRET",
                ..
            }
        ));
    }

    #[test]
    fn oauth_with_both_client_secret_and_secret_file_is_conflict() {
        let mut vars = valid_oauth();
        vars.insert(
            "REDMINE_INTROSPECT_CLIENT_SECRET_FILE".to_string(),
            "/tmp/whatever".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));
    }

    #[test]
    fn oauth_on_stdio_transport_is_conflict() {
        let err = Config::from_map(&valid_oauth(), TransportKind::Stdio).unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));
    }

    #[test]
    fn oauth_base_url_with_userinfo_is_invalid() {
        for url in [
            "http://user:pass@localhost:3040",
            "http://user@localhost:3040",
            "http://:pass@localhost:3040",
            "http://@localhost:3040",
        ] {
            let mut vars = valid_oauth();
            vars.insert("REDMINE_MCP_BASE_URL".to_string(), url.to_string());
            let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_MCP_BASE_URL",
                        ..
                    }
                ),
                "{url} must be rejected"
            );
        }
    }

    #[test]
    fn oauth_base_url_with_query_is_invalid() {
        let mut vars = valid_oauth();
        vars.insert(
            "REDMINE_MCP_BASE_URL".to_string(),
            "http://localhost:3040/?x=1".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_BASE_URL",
                ..
            }
        ));
    }

    #[test]
    fn oauth_base_url_with_fragment_is_invalid() {
        let mut vars = valid_oauth();
        vars.insert(
            "REDMINE_MCP_BASE_URL".to_string(),
            "http://localhost:3040/#frag".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_BASE_URL",
                ..
            }
        ));
    }

    #[test]
    fn oauth_base_url_relative_is_invalid() {
        let mut vars = valid_oauth();
        vars.insert("REDMINE_MCP_BASE_URL".to_string(), "not a url".to_string());
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_BASE_URL",
                ..
            }
        ));
    }

    #[test]
    fn oauth_base_url_with_non_http_scheme_is_invalid() {
        let mut vars = valid_oauth();
        vars.insert(
            "REDMINE_MCP_BASE_URL".to_string(),
            "ftp://localhost:3040".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_BASE_URL",
                ..
            }
        ));
    }

    #[test]
    fn oauth_token_cache_ttl_defaults_to_60() {
        let config =
            Config::from_map(&valid_oauth(), TransportKind::Http).expect("should be valid");
        let AuthMode::OAuth(oauth) = &config.auth else {
            panic!("expected oauth mode");
        };
        assert_eq!(oauth.token_cache_ttl, Duration::from_mins(1));
    }

    #[test]
    fn oauth_token_cache_ttl_zero_is_accepted() {
        let mut vars = valid_oauth();
        vars.insert(
            "REDMINE_OAUTH_TOKEN_CACHE_TTL_SECONDS".to_string(),
            "0".to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Http).expect("should be valid");
        let AuthMode::OAuth(oauth) = &config.auth else {
            panic!("expected oauth mode");
        };
        assert_eq!(oauth.token_cache_ttl, Duration::ZERO);
    }

    #[test]
    fn oauth_token_cache_ttl_out_of_range_is_invalid() {
        let mut vars = valid_oauth();
        vars.insert(
            "REDMINE_OAUTH_TOKEN_CACHE_TTL_SECONDS".to_string(),
            "3601".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_OAUTH_TOKEN_CACHE_TTL_SECONDS",
                ..
            }
        ));
    }

    #[test]
    fn oauth_redacted_summary_omits_the_client_secret() {
        const SECRET: &str = "super-secret-introspect-value";
        let mut vars = valid_oauth();
        vars.insert(
            "REDMINE_INTROSPECT_CLIENT_SECRET".to_string(),
            SECRET.to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Http).expect("should be valid");
        let summary = config.redacted_summary().to_string();
        assert!(!summary.contains(SECRET));
        assert!(summary.contains("introspect-client"));
    }

    #[test]
    fn discovery_as_defaults_to_redmine() {
        let config = Config::from_map(&valid_oauth(), TransportKind::Http).expect("valid");
        let AuthMode::OAuth(oauth) = &config.auth else {
            panic!("expected oauth mode");
        };
        assert_eq!(oauth.discovery_as, DiscoveryAs::Redmine);
        assert_eq!(
            config.redacted_summary()["oauth"]["discovery_as"],
            "redmine"
        );
    }

    #[test]
    fn discovery_as_self_is_accepted() {
        let mut vars = valid_oauth();
        vars.insert("REDMINE_OAUTH_DISCOVERY_AS".to_string(), "self".to_string());
        let config = Config::from_map(&vars, TransportKind::Http).expect("valid");
        let AuthMode::OAuth(oauth) = &config.auth else {
            panic!("expected oauth mode");
        };
        assert_eq!(oauth.discovery_as, DiscoveryAs::SelfHosted);
    }

    #[test]
    fn discovery_as_unknown_value_is_invalid() {
        let mut vars = valid_oauth();
        vars.insert(
            "REDMINE_OAUTH_DISCOVERY_AS".to_string(),
            "bogus".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_OAUTH_DISCOVERY_AS",
                ..
            }
        ));
    }

    #[test]
    fn oauth_scopes_default_to_the_full_advertised_set() {
        let config = Config::from_map(&valid_oauth(), TransportKind::Http).expect("valid");
        let AuthMode::OAuth(oauth) = &config.auth else {
            panic!("expected oauth mode");
        };
        assert!(oauth.scopes.contains(&"view_project"));
        assert!(oauth.scopes.contains(&"edit_issues"));
        assert!(!oauth.scopes.contains(&"admin"));
    }

    #[test]
    fn read_only_mode_narrows_the_default_oauth_scopes_to_read_scopes() {
        let mut vars = valid_oauth();
        vars.insert("REDMINE_MCP_READ_ONLY".to_string(), "true".to_string());
        let config = Config::from_map(&vars, TransportKind::Http).expect("valid");
        let AuthMode::OAuth(oauth) = &config.auth else {
            panic!("expected oauth mode");
        };
        assert!(oauth.scopes.contains(&"view_project"));
        assert!(!oauth.scopes.contains(&"edit_issues"));
    }

    #[test]
    fn redmine_mcp_scopes_narrows_and_preserves_advertised_order() {
        let mut vars = valid_oauth();
        vars.insert(
            "REDMINE_MCP_SCOPES".to_string(),
            "edit_issues view_project".to_string(), // reversed vs. advertised order
        );
        let config = Config::from_map(&vars, TransportKind::Http).expect("valid");
        let AuthMode::OAuth(oauth) = &config.auth else {
            panic!("expected oauth mode");
        };
        assert_eq!(oauth.scopes, vec!["view_project", "edit_issues"]);
    }

    #[test]
    fn redmine_mcp_scopes_rejects_an_out_of_set_scope_and_lists_the_accepted_set() {
        let mut vars = valid_oauth();
        vars.insert("REDMINE_MCP_READ_ONLY".to_string(), "true".to_string());
        vars.insert(
            "REDMINE_MCP_SCOPES".to_string(),
            "edit_issues".to_string(), // write-only scope, but read_only is set
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        let ConfigError::Invalid {
            var: "REDMINE_MCP_SCOPES",
            because,
            ..
        } = err
        else {
            panic!("expected an Invalid REDMINE_MCP_SCOPES error, got {err:?}");
        };
        assert!(because.contains("edit_issues"));
        assert!(
            because.contains("view_project"),
            "should list the accepted set: {because}"
        );
    }

    #[test]
    fn redmine_mcp_scopes_blank_value_is_treated_as_unset() {
        let mut vars = valid_oauth();
        vars.insert("REDMINE_MCP_SCOPES".to_string(), String::new());
        let config = Config::from_map(&vars, TransportKind::Http).expect("valid");
        let AuthMode::OAuth(oauth) = &config.auth else {
            panic!("expected oauth mode");
        };
        assert!(oauth.scopes.contains(&"edit_issues"));
    }

    #[test]
    fn scope_enforcement_defaults_to_on() {
        let config = Config::from_map(&valid_oauth(), TransportKind::Http).expect("valid");
        let AuthMode::OAuth(oauth) = &config.auth else {
            panic!("expected oauth mode");
        };
        assert!(oauth.scope_enforcement);
        assert_eq!(
            config.redacted_summary()["oauth"]["scope_enforcement"],
            true
        );
    }

    #[test]
    fn scope_enforcement_off_is_accepted_and_logs_a_warning() {
        let mut vars = valid_oauth();
        vars.insert(
            "REDMINE_OAUTH_SCOPE_ENFORCEMENT".to_string(),
            "off".to_string(),
        );
        let (config, captured) = capture_warnings(|| {
            Config::from_map(&vars, TransportKind::Http).expect("should be valid")
        });

        let AuthMode::OAuth(oauth) = &config.auth else {
            panic!("expected oauth mode");
        };
        assert!(!oauth.scope_enforcement);
        assert_eq!(
            config.redacted_summary()["oauth"]["scope_enforcement"],
            false
        );
        assert!(captured.contains("REDMINE_OAUTH_SCOPE_ENFORCEMENT=off"));
    }

    #[test]
    fn scope_enforcement_unknown_value_is_invalid() {
        let mut vars = valid_oauth();
        vars.insert(
            "REDMINE_OAUTH_SCOPE_ENFORCEMENT".to_string(),
            "bogus".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_OAUTH_SCOPE_ENFORCEMENT",
                ..
            }
        ));
    }

    // --- oauth-proxy ------------------------------------------------------

    fn valid_oauth_proxy() -> EnvMap {
        let mut vars = valid_oauth();
        vars.insert("REDMINE_AUTH_MODE".to_string(), "oauth-proxy".to_string());
        vars
    }

    fn as_oauth_proxy(config: &Config) -> &OAuthProxyConfig {
        let AuthMode::OAuthProxy(proxy) = &config.auth else {
            panic!("expected oauth-proxy mode, got {config:?}");
        };
        proxy
    }

    #[test]
    fn oauth_proxy_with_valid_config_succeeds_on_http() {
        let config =
            Config::from_map(&valid_oauth_proxy(), TransportKind::Http).expect("should be valid");
        assert_eq!(config.auth_mode_label(), "oauth-proxy");
    }

    /// Inventory B1: `scope_enforcement_active()` reads this flag off
    /// `Config::oauth_resource()`, so proxy mode getting a default of `true`
    /// here is what makes that positive, asserted (not panic-absence)
    /// behaviour.
    #[test]
    fn oauth_proxy_scope_enforcement_defaults_to_on() {
        let config =
            Config::from_map(&valid_oauth_proxy(), TransportKind::Http).expect("should be valid");
        assert!(as_oauth_proxy(&config).resource.scope_enforcement);
        assert!(config.oauth_resource().is_some_and(|o| o.scope_enforcement));
    }

    #[test]
    fn oauth_proxy_on_stdio_is_conflict() {
        let err = Config::from_map(&valid_oauth_proxy(), TransportKind::Stdio).unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));
    }

    #[test]
    fn oauth_proxy_without_base_url_is_missing() {
        let mut vars = valid_oauth_proxy();
        vars.remove("REDMINE_MCP_BASE_URL");
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing {
                var: "REDMINE_MCP_BASE_URL",
                ..
            }
        ));
    }

    #[test]
    fn oauth_proxy_without_introspection_credentials_is_missing() {
        let mut vars = valid_oauth_proxy();
        vars.remove("REDMINE_INTROSPECT_CLIENT_SECRET");
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing {
                var: "REDMINE_INTROSPECT_CLIENT_SECRET",
                ..
            }
        ));
    }

    #[test]
    fn oauth_proxy_discovery_as_defaults_to_self_hosted_even_though_unset() {
        let config =
            Config::from_map(&valid_oauth_proxy(), TransportKind::Http).expect("should be valid");
        assert_eq!(
            as_oauth_proxy(&config).resource.discovery_as,
            DiscoveryAs::SelfHosted
        );
    }

    #[test]
    fn oauth_proxy_explicit_self_discovery_is_accepted() {
        let mut vars = valid_oauth_proxy();
        vars.insert("REDMINE_OAUTH_DISCOVERY_AS".to_string(), "self".to_string());
        let config = Config::from_map(&vars, TransportKind::Http).expect("should be valid");
        assert_eq!(
            as_oauth_proxy(&config).resource.discovery_as,
            DiscoveryAs::SelfHosted
        );
    }

    #[test]
    fn oauth_proxy_explicit_redmine_discovery_is_conflict() {
        let mut vars = valid_oauth_proxy();
        vars.insert(
            "REDMINE_OAUTH_DISCOVERY_AS".to_string(),
            "redmine".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));
    }

    #[test]
    fn oauth_proxy_upstream_client_defaults_to_the_introspection_client() {
        let config =
            Config::from_map(&valid_oauth_proxy(), TransportKind::Http).expect("should be valid");
        let proxy = as_oauth_proxy(&config);
        assert_eq!(proxy.upstream_client_id, "introspect-client");
    }

    #[test]
    fn oauth_proxy_explicit_upstream_client_overrides_the_default() {
        let mut vars = valid_oauth_proxy();
        vars.insert(
            "REDMINE_OAUTH_CLIENT_ID".to_string(),
            "upstream-client".to_string(),
        );
        vars.insert(
            "REDMINE_OAUTH_CLIENT_SECRET".to_string(),
            "upstream-secret".to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Http).expect("should be valid");
        assert_eq!(
            as_oauth_proxy(&config).upstream_client_id,
            "upstream-client"
        );
    }

    #[test]
    fn oauth_proxy_upstream_client_id_without_secret_is_conflict() {
        let mut vars = valid_oauth_proxy();
        vars.insert(
            "REDMINE_OAUTH_CLIENT_ID".to_string(),
            "upstream-client".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));
    }

    #[test]
    fn oauth_proxy_upstream_client_secret_without_id_is_conflict() {
        let mut vars = valid_oauth_proxy();
        vars.insert(
            "REDMINE_OAUTH_CLIENT_SECRET".to_string(),
            "upstream-secret".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));
    }

    #[test]
    fn oauth_proxy_redirects_default_to_loopback() {
        let config =
            Config::from_map(&valid_oauth_proxy(), TransportKind::Http).expect("should be valid");
        assert_eq!(
            as_oauth_proxy(&config).redirects.summary_label(),
            "loopback"
        );
    }

    #[test]
    fn oauth_proxy_redirects_star_is_any_and_warns() {
        let mut vars = valid_oauth_proxy();
        vars.insert(
            "REDMINE_MCP_ALLOWED_CLIENT_REDIRECT_URIS".to_string(),
            "*".to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Http).expect("should be valid");
        assert_eq!(as_oauth_proxy(&config).redirects.summary_label(), "any");
    }

    #[test]
    fn oauth_proxy_redirects_parse_a_pattern_list() {
        let mut vars = valid_oauth_proxy();
        vars.insert(
            "REDMINE_MCP_ALLOWED_CLIENT_REDIRECT_URIS".to_string(),
            "https://app.example.com/*, https://*.example.org/*".to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Http).expect("should be valid");
        assert_eq!(
            as_oauth_proxy(&config).redirects.summary_label(),
            "2 pattern(s)"
        );
    }

    #[test]
    fn oauth_proxy_redirects_rejects_an_unparseable_pattern() {
        let mut vars = valid_oauth_proxy();
        vars.insert(
            "REDMINE_MCP_ALLOWED_CLIENT_REDIRECT_URIS".to_string(),
            "not-a-pattern".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_ALLOWED_CLIENT_REDIRECT_URIS",
                ..
            }
        ));
    }

    #[test]
    fn oauth_proxy_jwt_signing_key_is_accepted_and_warns() {
        let mut vars = valid_oauth_proxy();
        vars.insert(
            "REDMINE_MCP_JWT_SIGNING_KEY".to_string(),
            "unused-value".to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Http).expect("should be valid");
        let captured = unused_warnings(&vars, TransportKind::Http);

        assert_eq!(config.auth_mode_label(), "oauth-proxy");
        assert!(captured.contains("REDMINE_MCP_JWT_SIGNING_KEY"));
        assert!(!captured.contains("unused-value"));
    }

    #[test]
    fn jwt_signing_key_outside_oauth_proxy_warns_instead_of_silent_no_op() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_MCP_JWT_SIGNING_KEY".to_string(),
            "unused-value".to_string(),
        );
        let captured = unused_warnings(&vars, TransportKind::Stdio);
        assert!(captured.contains("REDMINE_MCP_JWT_SIGNING_KEY"));
        assert!(!captured.contains("unused-value"));
    }

    #[test]
    fn oauth_proxy_redacted_summary_includes_upstream_client_id_but_no_secret() {
        const SECRET: &str = "super-secret-upstream-value";
        let mut vars = valid_oauth_proxy();
        vars.insert(
            "REDMINE_OAUTH_CLIENT_ID".to_string(),
            "upstream-client".to_string(),
        );
        vars.insert(
            "REDMINE_OAUTH_CLIENT_SECRET".to_string(),
            SECRET.to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Http).expect("should be valid");
        let summary = config.redacted_summary();
        assert_eq!(summary["auth_mode"], "oauth-proxy");
        assert_eq!(summary["oauth"]["upstream_client_id"], "upstream-client");
        assert_eq!(summary["oauth"]["redirect_policy"], "loopback");
        let rendered = summary.to_string();
        assert!(!rendered.contains(SECRET));
    }

    #[test]
    fn unknown_auth_mode_message_lists_oauth_proxy() {
        let mut vars = valid_legacy();
        vars.insert("REDMINE_AUTH_MODE".to_string(), "bogus".to_string());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(format!("{err}").contains("oauth-proxy"));
    }

    #[test]
    fn ssl_verify_false_is_accepted() {
        let mut vars = valid_legacy();
        vars.insert("REDMINE_SSL_VERIFY".to_string(), "false".to_string());
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert!(!config.redmine.ssl_verify);
    }

    fn cert_fixture(name: &str) -> String {
        // The redmine-client crate's throwaway TLS fixtures; see
        // crates/redmine-client/tests/certs/README.md.
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../redmine-client/tests/certs")
            .join(name)
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn username_password_pair_is_the_legacy_credential() {
        let vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_USERNAME", "alice"),
            ("REDMINE_PASSWORD", "hunter2-secret"),
        ]);
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        let AuthMode::Legacy { credential } = &config.auth else {
            panic!("expected legacy mode");
        };
        assert!(matches!(credential, Credential::Basic { user, .. } if user == "alice"));
        let summary = config.redacted_summary();
        assert_eq!(summary["legacy_credential"], "username_password");
        assert!(!summary.to_string().contains("hunter2-secret"));
        assert!(!format!("{config:?}").contains("hunter2-secret"));
    }

    #[test]
    fn username_without_password_is_missing() {
        let vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_USERNAME", "alice"),
        ]);
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing {
                var: "REDMINE_PASSWORD",
                ..
            }
        ));
    }

    #[test]
    fn password_without_username_is_missing() {
        let vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_PASSWORD", "hunter2-secret"),
        ]);
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing {
                var: "REDMINE_USERNAME",
                ..
            }
        ));
        assert!(!format!("{err}").contains("hunter2-secret"));
    }

    #[test]
    fn api_key_and_username_password_together_is_conflict() {
        let mut vars = valid_legacy();
        vars.insert("REDMINE_USERNAME".to_string(), "alice".to_string());
        vars.insert("REDMINE_PASSWORD".to_string(), "hunter2-secret".to_string());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));
        assert!(!format!("{err}").contains("hunter2-secret"));
        assert!(!format!("{err}").contains("test-key"));
    }

    #[test]
    fn username_with_colon_is_invalid() {
        let vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_USERNAME", "alice:bob"),
            ("REDMINE_PASSWORD", "hunter2-secret"),
        ]);
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_USERNAME",
                ..
            }
        ));
    }

    #[test]
    fn username_password_outside_legacy_warns_instead_of_silent_no_op() {
        let mut vars = valid_oauth();
        vars.insert("REDMINE_USERNAME".to_string(), "alice".to_string());
        vars.insert("REDMINE_PASSWORD".to_string(), "hunter2-secret".to_string());
        vars.insert("REDMINE_API_KEY".to_string(), "test-key".to_string());
        let captured = unused_warnings(&vars, TransportKind::Http);
        assert!(captured.contains("REDMINE_USERNAME is set but unused"));
        assert!(captured.contains("REDMINE_API_KEY"));
        assert!(!captured.contains("hunter2-secret"));
        assert!(!captured.contains("test-key"));
    }

    #[test]
    fn ssl_cert_and_client_cert_files_are_read_and_applied() {
        let mut vars = valid_legacy();
        vars.insert("REDMINE_SSL_CERT".to_string(), cert_fixture("ca.pem"));
        vars.insert(
            "REDMINE_SSL_CLIENT_CERT".to_string(),
            cert_fixture("client_identity.pem"),
        );
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert!(config.redmine.ssl_cert_pem.is_some());
        assert!(config.redmine.ssl_client_cert_pem.is_some());
        let summary = config.redacted_summary();
        assert_eq!(summary["redmine"]["ssl_cert_configured"], true);
        assert_eq!(summary["redmine"]["ssl_client_cert_configured"], true);
        // The client identity holds a private key: neither Debug nor the
        // summary may render PEM material.
        assert!(!format!("{config:?}").contains("PRIVATE KEY"));
        assert!(!summary.to_string().contains("PRIVATE KEY"));
        let builder = config
            .redmine
            .apply_tls_options(RedmineClientBuilder::new(config.redmine.url.clone()))
            .expect("TLS options should apply");
        assert!(builder.build().is_ok());
    }

    #[test]
    fn ssl_cert_missing_file_is_invalid() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_SSL_CERT".to_string(),
            "/nonexistent/ca.pem".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_SSL_CERT",
                ..
            }
        ));
    }

    #[test]
    fn ssl_client_cert_missing_file_is_invalid() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_SSL_CLIENT_CERT".to_string(),
            "/nonexistent/client.pem".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_SSL_CLIENT_CERT",
                ..
            }
        ));
    }

    #[test]
    fn ssl_cert_garbage_file_is_invalid() {
        let path = std::env::temp_dir().join(format!(
            "ruprogress-mcp-test-garbage-cert-{}",
            std::process::id()
        ));
        std::fs::write(&path, "this is not a PEM certificate").expect("write temp file");
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_SSL_CERT".to_string(),
            path.to_string_lossy().into_owned(),
        );
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        std::fs::remove_file(&path).ok();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_SSL_CERT",
                ..
            }
        ));
    }

    #[test]
    fn ssl_client_cert_without_key_is_invalid() {
        // A certificate alone is not an mTLS identity.
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_SSL_CLIENT_CERT".to_string(),
            cert_fixture("ca.pem"),
        );
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_SSL_CLIENT_CERT",
                ..
            }
        ));
    }

    fn tls_config(scheme: &str, verify: bool, ca: bool, client: bool) -> RedmineConfig {
        RedmineConfig {
            url: format!("{scheme}://redmine.example.com").parse().unwrap(),
            ssl_verify: verify,
            ssl_cert_pem: ca.then(Vec::new),
            ssl_client_cert_pem: client.then(Vec::new),
            version: None,
        }
    }

    #[test]
    fn ssl_certs_on_http_url_warn_instead_of_silent_no_op() {
        let warnings = tls_warnings(&tls_config("http", true, true, false), false).join("\n");
        assert!(warnings.contains("REDMINE_SSL_CERT is set but REDMINE_URL is http"));
    }

    #[test]
    fn ssl_cert_with_verify_false_warns_instead_of_silent_no_op() {
        let warnings = tls_warnings(&tls_config("https", false, true, false), true).join("\n");
        assert!(warnings.contains("REDMINE_SSL_CERT"));
        assert!(warnings.contains("REDMINE_SSL_VERIFY=false"));
    }

    #[test]
    fn fastmcp_home_warns_instead_of_silent_no_op() {
        let mut vars = valid_legacy();
        vars.insert("FASTMCP_HOME".to_string(), "/some/state/dir".to_string());
        let captured = unused_warnings(&vars, TransportKind::Stdio);
        assert!(captured.contains("FASTMCP_HOME"));
        assert!(!captured.contains("/some/state/dir"));
    }

    fn temp_file(name: &str, contents: &[u8]) -> String {
        let path =
            std::env::temp_dir().join(format!("ruprogress-mcp-test-{name}-{}", std::process::id()));
        std::fs::write(&path, contents).expect("write temp file");
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn username_with_control_character_is_invalid() {
        for user in ["alice\tbob", "alice\nbob", "alice\u{7f}"] {
            let vars = map(&[
                ("REDMINE_URL", "https://redmine.example.com"),
                ("REDMINE_USERNAME", user),
                ("REDMINE_PASSWORD", "hunter2-secret"),
            ]);
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_USERNAME",
                        ..
                    }
                ),
                "{user:?}: {err:?}"
            );
        }
    }

    #[test]
    fn password_file_is_the_legacy_credential() {
        let path = temp_file("password", b"file-password\n");
        let mut vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_USERNAME", "alice"),
        ]);
        vars.insert("REDMINE_PASSWORD_FILE".to_string(), path.clone());
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert!(matches!(config.auth, AuthMode::Legacy { .. }));
        assert_eq!(
            config.redacted_summary()["legacy_credential"],
            "username_password"
        );
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn password_and_password_file_together_is_conflict() {
        let path = temp_file("password-conflict", b"file-password\n");
        let mut vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_USERNAME", "alice"),
            ("REDMINE_PASSWORD", "hunter2-secret"),
        ]);
        vars.insert("REDMINE_PASSWORD_FILE".to_string(), path.clone());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        std::fs::remove_file(&path).ok();
        assert!(matches!(err, ConfigError::Conflict { .. }), "{err:?}");
        assert!(!format!("{err}").contains("hunter2-secret"));
        assert!(!format!("{err}").contains("file-password"));
    }

    #[test]
    fn empty_secret_file_is_invalid_for_every_secret() {
        // The shared secret() root: every *_FILE secret rejects a file
        // that is empty once the one trailing newline is trimmed,
        // instead of booting with an empty credential.
        for (var, contents) in [
            ("REDMINE_API_KEY", &b""[..]),
            ("REDMINE_PASSWORD", &b"\n"[..]),
            ("REDMINE_INTROSPECT_CLIENT_SECRET", &b"\r\n"[..]),
            ("REDMINE_OAUTH_CLIENT_SECRET", &b""[..]),
        ] {
            let path = temp_file(&format!("empty-{var}"), contents);
            let vars = map(&[(&format!("{var}_FILE"), &path)]);
            let err = secret(&vars, var).unwrap_err();
            std::fs::remove_file(&path).ok();
            assert!(
                matches!(err, ConfigError::Invalid { var: v, .. } if v == var),
                "{var}: {err:?}"
            );
            assert!(format!("{err}").contains("empty"), "{var}: {err}");
        }
        // And through the full config path, not only the helper.
        let path = temp_file("empty-password-config", b"\n");
        let mut vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_USERNAME", "alice"),
        ]);
        vars.insert("REDMINE_PASSWORD_FILE".to_string(), path.clone());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        std::fs::remove_file(&path).ok();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_PASSWORD",
                ..
            }
        ));
    }

    #[test]
    fn credential_conflict_and_missing_messages_have_no_literal_space_runs() {
        let mut vars = valid_legacy();
        vars.insert("REDMINE_USERNAME".to_string(), "alice".to_string());
        vars.insert("REDMINE_PASSWORD".to_string(), "hunter2-secret".to_string());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(!format!("{err}").contains("  "), "{err}");

        let vars = map(&[("REDMINE_URL", "https://redmine.example.com")]);
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(!format!("{err}").contains("  "), "{err}");
    }

    #[test]
    fn operator_message_literals_have_no_space_runs() {
        // A line-continuation indent left inside a plain literal
        // renders as a run of spaces in the operator-facing message
        // (the ATTACHMENTS_DIR blank error shipped 23). Scan every
        // production string literal in the files carrying operator
        // messages in this package — config errors here, and the
        // log-filter and payload-floor warnings in main.rs: rendered
        // content (continuations and escapes resolved) must not
        // contain a double space.
        for (file, source) in [
            ("config.rs", include_str!("config.rs")),
            ("main.rs", include_str!("main.rs")),
        ] {
            let production = source
                .split("#[cfg(test)]")
                .next()
                .expect("production part");
            let mut chars = production.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '/' && chars.peek() == Some(&'/') {
                    for c in chars.by_ref() {
                        if c == '\n' {
                            break;
                        }
                    }
                } else if c == '"' {
                    let mut content = String::new();
                    while let Some(c) = chars.next() {
                        match c {
                            '"' => break,
                            '\\' if chars.peek() == Some(&'\n') => {
                                // Line continuation: the newline and
                                // the next line's indent are not
                                // content.
                                chars.next();
                                while chars.peek().is_some_and(|c| c.is_whitespace()) {
                                    chars.next();
                                }
                            }
                            '\\' => {
                                // An escaped character is one rendered
                                // character, never a space run.
                                chars.next();
                                content.push('x');
                            }
                            c => content.push(c),
                        }
                    }
                    assert!(
                        !content.contains("  "),
                        "space run in {file} string literal: {content:?}"
                    );
                }
            }
        }
    }

    fn identity_parts() -> (String, String) {
        let identity =
            std::fs::read_to_string(cert_fixture("client_identity.pem")).expect("fixture");
        let split = identity
            .find("-----BEGIN PRIVATE KEY-----")
            .expect("key block");
        (identity[..split].to_string(), identity[split..].to_string())
    }

    #[test]
    fn ssl_client_cert_with_mismatched_key_is_invalid() {
        // The CA certificate paired with the client's unrelated key:
        // parseable PEM, but no TLS handshake could ever use it.
        let ca = std::fs::read_to_string(cert_fixture("ca.pem")).expect("fixture");
        let (_, key) = identity_parts();
        let path = temp_file("mismatched-identity", format!("{ca}{key}").as_bytes());
        let mut vars = valid_legacy();
        vars.insert("REDMINE_SSL_CLIENT_CERT".to_string(), path.clone());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        std::fs::remove_file(&path).ok();
        assert!(
            matches!(
                err,
                ConfigError::Invalid {
                    var: "REDMINE_SSL_CLIENT_CERT",
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(format!("{err}").contains("REDMINE_SSL_CLIENT_CERT"));
    }

    #[test]
    fn ssl_client_cert_with_two_keys_or_two_certs_is_invalid() {
        let (cert, key) = identity_parts();
        for (name, contents) in [
            ("two-keys", format!("{cert}{key}{key}")),
            ("two-certs", format!("{cert}{cert}{key}")),
            ("key-only", key.clone()),
        ] {
            let path = temp_file(name, contents.as_bytes());
            let mut vars = valid_legacy();
            vars.insert("REDMINE_SSL_CLIENT_CERT".to_string(), path.clone());
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            std::fs::remove_file(&path).ok();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_SSL_CLIENT_CERT",
                        ..
                    }
                ),
                "{name}: {err:?}"
            );
        }
    }

    #[test]
    fn ssl_cert_bundle_containing_a_private_key_is_invalid() {
        let (cert, key) = identity_parts();
        let path = temp_file("ca-with-key", format!("{cert}{key}").as_bytes());
        let mut vars = valid_legacy();
        vars.insert("REDMINE_SSL_CERT".to_string(), path.clone());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        std::fs::remove_file(&path).ok();
        assert!(
            matches!(
                err,
                ConfigError::Invalid {
                    var: "REDMINE_SSL_CERT",
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn ssl_pem_file_over_one_mib_is_invalid() {
        let oversize = vec![b'A'; usize::try_from(MAX_PEM_FILE_BYTES).unwrap() + 1];
        for var in ["REDMINE_SSL_CERT", "REDMINE_SSL_CLIENT_CERT"] {
            let path = temp_file(&format!("oversize-{var}"), &oversize);
            let mut vars = valid_legacy();
            vars.insert(var.to_string(), path.clone());
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            std::fs::remove_file(&path).ok();
            assert!(
                matches!(err, ConfigError::Invalid { var: v, .. } if v == var),
                "{var}: {err:?}"
            );
            assert!(format!("{err}").contains("larger"), "{var}: {err}");
        }
    }

    #[test]
    fn ssl_client_cert_only_on_http_url_warns() {
        let warnings = tls_warnings(&tls_config("http", true, false, true), false).join("\n");
        assert!(warnings.contains("REDMINE_SSL_CLIENT_CERT is set but REDMINE_URL is http"));
        assert!(!warnings.contains("REDMINE_SSL_CERT is set"));
    }

    #[test]
    fn ssl_verify_set_on_http_url_warns_as_no_op() {
        for verify in [true, false] {
            let warnings = tls_warnings(&tls_config("http", verify, false, false), true).join("\n");
            assert!(
                warnings.contains("REDMINE_SSL_VERIFY is set but REDMINE_URL is http"),
                "{verify}: {warnings}"
            );
            assert!(
                !warnings.contains("verification is disabled"),
                "{verify}: {warnings}"
            );
        }
        // Unset on http, and set-true on https, stay quiet.
        assert_eq!(
            tls_warnings(&tls_config("http", true, false, false), false),
            Vec::<&str>::new()
        );
        assert_eq!(
            tls_warnings(&tls_config("https", true, true, true), true),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn http_redmine_url_warns_credentials_unencrypted_in_every_mode() {
        let per_user = map(&[
            ("REDMINE_URL", "http://redmine.example.com"),
            ("REDMINE_AUTH_MODE", "legacy-per-user"),
            ("REDMINE_PER_USER_TRUST_PROXY", "true"),
        ]);
        for (vars, kind, needle) in [
            (valid_legacy(), TransportKind::Stdio, "legacy credential"),
            (per_user, TransportKind::Http, "per-user API key"),
            (
                valid_oauth(),
                TransportKind::Http,
                "introspection client secret",
            ),
            (
                valid_oauth_proxy(),
                TransportKind::Http,
                "upstream client secrets",
            ),
        ] {
            let config = Config::from_map(&vars, kind).expect("should be valid");
            let warning = http_credential_warning(&config.auth);
            assert!(warning.contains("REDMINE_URL is http"), "{warning}");
            assert!(warning.contains(needle), "{needle}: {warning}");
            assert!(warning.contains("unencrypted"), "{warning}");
            assert!(!warning.contains("  "), "{warning}");
        }
    }

    #[test]
    fn mode_gated_names_warn_when_set_where_they_cannot_take_effect() {
        // oauth mode: oauth-proxy-only and legacy-per-user-only names.
        let mut vars = valid_oauth();
        for (name, value) in [
            ("REDMINE_OAUTH_CLIENT_ID", "upstream"),
            ("REDMINE_OAUTH_CLIENT_SECRET", "upstream-secret"),
            ("REDMINE_MCP_ALLOWED_CLIENT_REDIRECT_URIS", "*"),
            ("REDMINE_PER_USER_AUDIT_IDENTITY", "true"),
            ("REDMINE_PER_USER_TRUST_PROXY", "true"),
        ] {
            vars.insert(name.to_string(), value.to_string());
        }
        let captured = unused_warnings(&vars, TransportKind::Http);
        for name in [
            "REDMINE_OAUTH_CLIENT_ID",
            "REDMINE_OAUTH_CLIENT_SECRET",
            "REDMINE_MCP_ALLOWED_CLIENT_REDIRECT_URIS",
            "REDMINE_PER_USER_AUDIT_IDENTITY",
            "REDMINE_PER_USER_TRUST_PROXY",
        ] {
            assert!(
                captured.contains(&format!("{name} is set but unused")),
                "{name}: {captured}"
            );
        }
        assert!(!captured.contains("upstream-secret"), "{captured}");
    }

    #[test]
    fn oauth_and_http_names_warn_in_legacy_stdio() {
        let mut vars = valid_legacy();
        for (name, value) in [
            ("REDMINE_OAUTH_CLIENT_SECRET", "upstream-secret"),
            ("REDMINE_INTROSPECT_CLIENT_ID", "introspect"),
            ("REDMINE_INTROSPECT_CLIENT_SECRET", "introspect-secret"),
            ("REDMINE_MCP_BASE_URL", "http://localhost:3040"),
            ("REDMINE_OAUTH_TOKEN_CACHE_TTL_SECONDS", "60"),
            ("REDMINE_OAUTH_DISCOVERY_AS", "self"),
            ("REDMINE_MCP_SCOPES", "view_issues"),
            ("REDMINE_OAUTH_SCOPE_ENFORCEMENT", "off"),
            ("REDMINE_PER_USER_TRUST_PROXY", "true"),
            ("REDMINE_PER_USER_AUDIT_IDENTITY", "true"),
            ("SERVER_HOST", "127.0.0.1"),
            ("SERVER_PORT", "9000"),
            ("PUBLIC_HOST", "mcp.example.com"),
            ("PUBLIC_PORT", "443"),
            ("PUBLIC_SCHEME", "https"),
            ("FASTMCP_STREAMABLE_HTTP_PATH", "/mcp"),
            ("REDMINE_MCP_ALLOWED_HOSTS", "mcp.example.com"),
            ("REDMINE_MCP_ALLOWED_ORIGINS", "https://app.example.com"),
            ("REDMINE_MCP_MAX_REQUEST_BODY_BYTES", "4194304"),
            ("HEALTH_INTROSPECTION_TTL_SECONDS", "30"),
            ("REDMINE_MCP_RATE_LIMIT_ENABLED", "true"),
            ("REDMINE_MCP_RATE_LIMIT_RPS", "10"),
            ("REDMINE_MCP_RATE_LIMIT_BURST", "40"),
            ("REDMINE_MCP_RATE_LIMIT_AUTH_RPS", "1"),
            ("REDMINE_MCP_RATE_LIMIT_AUTH_BURST", "10"),
            ("REDMINE_MCP_RATE_LIMIT_MAX_KEYS", "10000"),
            ("REDMINE_MCP_ALLOW_UNAUTHENTICATED_NETWORK", "true"),
        ] {
            vars.insert(name.to_string(), value.to_string());
        }
        let captured = unused_warnings(&vars, TransportKind::Stdio);
        for name in vars.keys() {
            if name == "REDMINE_URL" || name == "REDMINE_API_KEY" {
                continue;
            }
            assert!(
                captured.contains(&format!("{name} is set but unused")),
                "{name}: {captured}"
            );
        }
        assert!(!captured.contains("upstream-secret"), "{captured}");
        assert!(!captured.contains("introspect-secret"), "{captured}");
    }

    #[test]
    fn http_names_that_qualify_nothing_warn_on_http() {
        // Strict rate-limit class outside oauth-proxy, the network
        // attestation on a loopback legacy bind, and PUBLIC_PORT /
        // PUBLIC_SCHEME with no PUBLIC_HOST to qualify (explicit
        // allowed-hosts, so the derived-allowlist Conflict never runs).
        let mut vars = valid_legacy();
        for (name, value) in [
            ("REDMINE_MCP_RATE_LIMIT_AUTH_RPS", "1"),
            ("REDMINE_MCP_RATE_LIMIT_AUTH_BURST", "10"),
            ("REDMINE_MCP_ALLOW_UNAUTHENTICATED_NETWORK", "true"),
            ("REDMINE_MCP_ALLOWED_HOSTS", "mcp.example.com"),
            ("PUBLIC_PORT", "443"),
            ("PUBLIC_SCHEME", "https"),
        ] {
            vars.insert(name.to_string(), value.to_string());
        }
        let captured = unused_warnings(&vars, TransportKind::Http);
        for name in [
            "REDMINE_MCP_RATE_LIMIT_AUTH_RPS",
            "REDMINE_MCP_RATE_LIMIT_AUTH_BURST",
            "REDMINE_MCP_ALLOW_UNAUTHENTICATED_NETWORK",
            "PUBLIC_PORT",
            "PUBLIC_SCHEME",
        ] {
            assert!(
                captured.contains(&format!("{name} is set but unused")),
                "{name}: {captured}"
            );
        }
        assert!(
            !captured.contains("REDMINE_MCP_ALLOWED_HOSTS is set but unused"),
            "{captured}"
        );
    }

    #[test]
    fn empty_recognised_values_warn_instead_of_silent_unset() {
        let mut vars = valid_legacy();
        for name in [
            "FASTMCP_HOME",
            "REDMINE_SSL_CERT",
            "REDMINE_MCP_JWT_SIGNING_KEY_FILE",
            "REDMINE_OAUTH_CLIENT_ID",
        ] {
            vars.insert(name.to_string(), String::new());
        }
        let captured = unused_warnings(&vars, TransportKind::Stdio);
        // An empty value warns as empty (emitted before parsing, so it
        // is named even when the boot then refuses); the unused
        // warning does not repeat it.
        for name in [
            "FASTMCP_HOME",
            "REDMINE_MCP_JWT_SIGNING_KEY_FILE",
            "REDMINE_OAUTH_CLIENT_ID",
        ] {
            assert!(
                captured.contains(&format!("{name} is set but empty")),
                "{name}: {captured}"
            );
            assert!(
                !captured.contains(&format!("{name} is set but unused")),
                "{name}: {captured}"
            );
        }
        assert!(
            captured.contains("REDMINE_SSL_CERT is set but empty"),
            "{captured}"
        );

        let mut vars = valid_legacy();
        vars.insert("SERVER_PORT".to_string(), String::new());
        let captured = unused_warnings(&vars, TransportKind::Http);
        assert!(
            captured.contains("SERVER_PORT is set but empty"),
            "{captured}"
        );
    }

    #[test]
    fn ssl_cert_bundle_rejects_any_private_key_label() {
        // The suffix rule, not an enumerated prefix list: openssl's
        // PKCS#8 `ENCRYPTED PRIVATE KEY`, `DSA`, an arbitrary future
        // prefix, and a non-canonical lowercase framing the PEM
        // parser would ignore all refuse as a CA bundle.
        let (cert, key) = identity_parts();
        for label in [
            "ENCRYPTED PRIVATE KEY",
            "DSA PRIVATE KEY",
            "FUTURE PRIVATE KEY",
            "private key",
        ] {
            let relabelled = key.replace("PRIVATE KEY", label);
            let path = temp_file(
                &format!("ca-with-{label}"),
                format!("{cert}{relabelled}").as_bytes(),
            );
            let mut vars = valid_legacy();
            vars.insert("REDMINE_SSL_CERT".to_string(), path.clone());
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            std::fs::remove_file(&path).ok();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_SSL_CERT",
                        ..
                    }
                ),
                "{label}: {err:?}"
            );
        }
        // The identity side of the same label: an encrypted key is
        // counted as the one key, then refused because it cannot be
        // used for TLS client authentication.
        let relabelled = key.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
        let path = temp_file(
            "encrypted-identity",
            format!("{cert}{relabelled}").as_bytes(),
        );
        let mut vars = valid_legacy();
        vars.insert("REDMINE_SSL_CLIENT_CERT".to_string(), path.clone());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        std::fs::remove_file(&path).ok();
        assert!(
            matches!(
                err,
                ConfigError::Invalid {
                    var: "REDMINE_SSL_CLIENT_CERT",
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn boolean_gated_off_names_warn_instead_of_silent_no_op() {
        // Rate-limit parameters with the limiter disabled.
        let mut vars = valid_legacy();
        for (name, value) in [
            ("REDMINE_MCP_RATE_LIMIT_ENABLED", "false"),
            ("REDMINE_MCP_RATE_LIMIT_RPS", "5"),
            ("REDMINE_MCP_RATE_LIMIT_BURST", "9"),
            ("REDMINE_MCP_RATE_LIMIT_AUTH_RPS", "2"),
            ("REDMINE_MCP_RATE_LIMIT_AUTH_BURST", "4"),
            ("REDMINE_MCP_RATE_LIMIT_MAX_KEYS", "7"),
        ] {
            vars.insert(name.to_string(), value.to_string());
        }
        let captured = unused_warnings(&vars, TransportKind::Http);
        for name in [
            "REDMINE_MCP_RATE_LIMIT_RPS",
            "REDMINE_MCP_RATE_LIMIT_BURST",
            "REDMINE_MCP_RATE_LIMIT_AUTH_RPS",
            "REDMINE_MCP_RATE_LIMIT_AUTH_BURST",
            "REDMINE_MCP_RATE_LIMIT_MAX_KEYS",
        ] {
            assert!(
                captured.contains(&format!("{name} is set but unused")),
                "{name}: {captured}"
            );
        }
        assert!(captured.contains("RATE_LIMIT_ENABLED=false"), "{captured}");

        // Cleanup interval with the sweeper disabled; expiry still
        // applies on lookup, so it does not warn.
        let mut vars = valid_legacy();
        vars.insert("AUTO_CLEANUP_ENABLED".to_string(), "false".to_string());
        vars.insert("CLEANUP_INTERVAL_MINUTES".to_string(), "99".to_string());
        vars.insert("ATTACHMENT_EXPIRES_MINUTES".to_string(), "30".to_string());
        let captured = unused_warnings(&vars, TransportKind::Stdio);
        assert!(
            captured.contains("CLEANUP_INTERVAL_MINUTES is set but unused"),
            "{captured}"
        );
        assert!(
            !captured.contains("ATTACHMENT_EXPIRES_MINUTES is set but unused"),
            "{captured}"
        );

        // Write-tool names under read-only mode.
        let mut vars = valid_legacy();
        vars.insert("REDMINE_MCP_READ_ONLY".to_string(), "true".to_string());
        vars.insert(
            "REDMINE_MCP_UPLOAD_FILE_ROOTS".to_string(),
            "/srv/uploads".to_string(),
        );
        vars.insert(
            "REDMINE_AUTOFILL_REQUIRED_CUSTOM_FIELDS".to_string(),
            "true".to_string(),
        );
        vars.insert(
            "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS".to_string(),
            "{\"Severity\": \"normal\"}".to_string(),
        );
        let captured = unused_warnings(&vars, TransportKind::Stdio);
        for name in [
            "REDMINE_MCP_UPLOAD_FILE_ROOTS",
            "REDMINE_AUTOFILL_REQUIRED_CUSTOM_FIELDS",
            "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS",
        ] {
            assert!(
                captured.contains(&format!("{name} is set but unused")),
                "{name}: {captured}"
            );
        }

        // Defaults with autofill off (the pre-existing precedent,
        // now in the same warning set).
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS".to_string(),
            "{\"Severity\": \"normal\"}".to_string(),
        );
        let captured = unused_warnings(&vars, TransportKind::Stdio);
        assert!(
            captured.contains("REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS is set but unused"),
            "{captured}"
        );
        assert!(captured.contains("AUTOFILL"), "{captured}");
        assert!(!captured.contains("Severity"), "{captured}");
    }

    #[test]
    fn blank_scopes_warn_instead_of_silent_full_set() {
        for (mut vars, kind) in [
            (valid_oauth(), TransportKind::Http),
            (valid_oauth_proxy(), TransportKind::Http),
        ] {
            vars.insert("REDMINE_MCP_SCOPES".to_string(), "  ".to_string());
            let captured = unused_warnings(&vars, kind);
            assert!(
                captured.contains("REDMINE_MCP_SCOPES is set but blank"),
                "{captured}"
            );
        }
    }

    #[test]
    fn empty_auth_mode_is_named_before_the_legacy_parse_failure() {
        // Empty AUTH_MODE defaults to legacy; with oauth vars set and
        // no legacy credential the boot refuses — the empty-value
        // warning is emitted before parsing, so AUTH_MODE is named
        // alongside the missing-credential error.
        let mut vars = valid_oauth();
        vars.insert("REDMINE_AUTH_MODE".to_string(), String::new());
        let warnings = empty_value_warnings(&vars).join("\n");
        assert!(
            warnings.contains("REDMINE_AUTH_MODE is set but empty"),
            "{warnings}"
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(
            matches!(
                err,
                ConfigError::Missing {
                    var: "REDMINE_API_KEY",
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn whitespace_only_credential_shapes_are_refused() {
        // Inline secret, username, client id, attachments dir: a
        // blank value must not boot as a credential/path that only
        // fails downstream unnamed.
        let mut vars = valid_legacy();
        vars.insert("REDMINE_API_KEY".to_string(), "  ".to_string());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(
            matches!(
                err,
                ConfigError::Invalid {
                    var: "REDMINE_API_KEY",
                    ..
                }
            ),
            "{err:?}"
        );

        let vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_USERNAME", " "),
            ("REDMINE_PASSWORD", "hunter2-secret"),
        ]);
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(
            matches!(
                err,
                ConfigError::Invalid {
                    var: "REDMINE_USERNAME",
                    ..
                }
            ),
            "{err:?}"
        );

        let mut vars = valid_oauth();
        vars.insert("REDMINE_INTROSPECT_CLIENT_ID".to_string(), " ".to_string());
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(
            matches!(
                err,
                ConfigError::Missing {
                    var: "REDMINE_INTROSPECT_CLIENT_ID",
                    ..
                }
            ),
            "{err:?}"
        );

        let mut vars = valid_legacy();
        vars.insert("ATTACHMENTS_DIR".to_string(), "  ".to_string());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(
            matches!(
                err,
                ConfigError::Invalid {
                    var: "ATTACHMENTS_DIR",
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(!format!("{err}").contains("  "), "{err}");

        // Whitespace-only secret file, like the empty one.
        let path = temp_file("blank-secret-file", b"  \n");
        let vars = map(&[("REDMINE_API_KEY_FILE", &path)]);
        let err = secret(&vars, "REDMINE_API_KEY").unwrap_err();
        std::fs::remove_file(&path).ok();
        assert!(
            matches!(
                err,
                ConfigError::Invalid {
                    var: "REDMINE_API_KEY",
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn blank_username_and_upstream_client_id_are_refused_before_pairing() {
        // Blank username with no password (or beside an API key) is
        // the same Invalid, not a misleading missing-password or
        // credential-conflict error: the blank check is shared and
        // runs before pairing.
        for vars in [
            map(&[
                ("REDMINE_URL", "https://redmine.example.com"),
                ("REDMINE_USERNAME", " "),
            ]),
            map(&[
                ("REDMINE_URL", "https://redmine.example.com"),
                ("REDMINE_USERNAME", " "),
                ("REDMINE_API_KEY", "k"),
            ]),
        ] {
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_USERNAME",
                        ..
                    }
                ),
                "{err:?}"
            );
        }

        // Blank upstream client id, with and without its secret:
        // never boots as a blank identity, and never silently falls
        // back to the introspection client either.
        for with_secret in [true, false] {
            let mut vars = valid_oauth_proxy();
            vars.insert("REDMINE_OAUTH_CLIENT_ID".to_string(), " ".to_string());
            if with_secret {
                vars.insert(
                    "REDMINE_OAUTH_CLIENT_SECRET".to_string(),
                    "upstream-secret".to_string(),
                );
            }
            let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_OAUTH_CLIENT_ID",
                        ..
                    }
                ),
                "with_secret={with_secret}: {err:?}"
            );
        }
    }

    #[test]
    fn jwt_signing_key_file_warns_instead_of_silent_no_op() {
        let mut vars = valid_oauth_proxy();
        vars.insert(
            "REDMINE_MCP_JWT_SIGNING_KEY_FILE".to_string(),
            "/run/secrets/unused".to_string(),
        );
        let captured = unused_warnings(&vars, TransportKind::Http);
        assert!(captured.contains("REDMINE_MCP_JWT_SIGNING_KEY_FILE is set but unused"));
        assert!(!captured.contains("/run/secrets/unused"), "{captured}");
    }

    #[test]
    fn unknown_auth_mode_is_invalid() {
        let mut vars = valid_legacy();
        vars.insert("REDMINE_AUTH_MODE".to_string(), "bogus".to_string());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_AUTH_MODE",
                ..
            }
        ));
    }

    #[test]
    fn valid_legacy_config_parses() {
        let config =
            Config::from_map(&valid_legacy(), TransportKind::Stdio).expect("should be valid");
        assert!(matches!(config.auth, AuthMode::Legacy { .. }));
        assert!(!config.read_only);
        assert_eq!(config.redmine.url.host_str(), Some("redmine.example.com"));
    }

    #[test]
    fn read_only_flag_parses() {
        let mut vars = valid_legacy();
        vars.insert("REDMINE_MCP_READ_ONLY".to_string(), "true".to_string());
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert!(config.read_only);
    }

    #[test]
    fn output_caps_default_to_200_items_and_256_kib() {
        let config =
            Config::from_map(&valid_legacy(), TransportKind::Stdio).expect("should be valid");
        assert_eq!(config.max_response_items, 200);
        assert_eq!(config.max_response_bytes, 256 * 1024);
    }

    #[test]
    fn output_caps_parse_from_env() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_MCP_MAX_RESPONSE_ITEMS".to_string(),
            "50".to_string(),
        );
        vars.insert(
            "REDMINE_MCP_MAX_RESPONSE_BYTES".to_string(),
            "1024".to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert_eq!(config.max_response_items, 50);
        assert_eq!(config.max_response_bytes, 1024);
    }

    #[test]
    fn output_caps_reject_zero() {
        for var in [
            "REDMINE_MCP_MAX_RESPONSE_ITEMS",
            "REDMINE_MCP_MAX_RESPONSE_BYTES",
        ] {
            let mut vars = valid_legacy();
            vars.insert(var.to_string(), "0".to_string());
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            assert!(matches!(err, ConfigError::Invalid { var: v, .. } if v == var));
        }
    }

    #[test]
    fn plugin_flags_default_false_and_parse_true() {
        let mut vars = valid_legacy();
        vars.insert("REDMINE_DMSF_ENABLED".to_string(), "true".to_string());
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert!(config.plugins.dmsf);
        assert!(!config.plugins.agile);
    }

    #[test]
    fn schema_dialect_defaults_to_strict() {
        let config =
            Config::from_map(&valid_legacy(), TransportKind::Stdio).expect("should be valid");
        assert_eq!(config.schema_dialect, SchemaDialect::Strict);
    }

    #[test]
    fn schema_dialect_parses_portable() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_MCP_SCHEMA_DIALECT".to_string(),
            "portable".to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert_eq!(config.schema_dialect, SchemaDialect::Portable);
    }

    #[test]
    fn schema_dialect_rejects_unknown_values() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_MCP_SCHEMA_DIALECT".to_string(),
            "bogus".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_SCHEMA_DIALECT",
                ..
            }
        ));
    }

    #[test]
    fn log_format_defaults_to_text() {
        let config =
            Config::from_map(&valid_legacy(), TransportKind::Stdio).expect("should be valid");
        assert_eq!(config.log_format, LogFormat::Text);
    }

    #[test]
    fn log_format_parses_json() {
        let mut vars = valid_legacy();
        vars.insert("REDMINE_MCP_LOG_FORMAT".to_string(), "json".to_string());
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert_eq!(config.log_format, LogFormat::Json);
    }

    #[test]
    fn log_format_rejects_unknown_values() {
        let mut vars = valid_legacy();
        vars.insert("REDMINE_MCP_LOG_FORMAT".to_string(), "bogus".to_string());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_LOG_FORMAT",
                ..
            }
        ));
    }

    #[test]
    fn redmine_version_is_unset_by_default() {
        let config =
            Config::from_map(&valid_legacy(), TransportKind::Stdio).expect("should be valid");
        assert_eq!(config.redmine.version, None);
        assert_eq!(config.redmine_version_advisory(), None);
        assert_eq!(config.redacted_summary()["redmine_version"], json!(null));
    }

    #[test]
    fn redmine_version_parses_and_is_summarized() {
        let mut vars = valid_legacy();
        vars.insert("REDMINE_VERSION".to_string(), "7.0.2".to_string());
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert_eq!(
            config.redmine.version,
            Some(RedmineVersion {
                major: 7,
                minor: 0,
                patch: 2
            })
        );
        assert_eq!(config.redacted_summary()["redmine_version"], "7.0.2");
        assert!(
            config
                .redmine_version_advisory()
                .is_some_and(|a| a.contains("7.0.2") && a.contains("7.0.3"))
        );
    }

    #[test]
    fn redmine_version_rejects_garbage() {
        for bad in [
            "banana",
            "7.0",
            "7.0.3.1",
            "7.0.x",
            "7..3",
            "-7.0.3",
            "+7.0.3",
            "7.0.3-rc1",
        ] {
            let mut vars = valid_legacy();
            vars.insert("REDMINE_VERSION".to_string(), bad.to_string());
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_VERSION",
                        ..
                    }
                ),
                "{bad}: {err:?}"
            );
        }
    }

    #[test]
    fn advisory_follows_the_per_series_floor_table() {
        let advisory = |raw: &str| raw.parse::<RedmineVersion>().unwrap().advisory();
        for (version, floor) in [
            ("6.0.11", Some("6.0.12")),
            ("6.1.5", Some("6.1.6")),
            ("7.0.2", Some("7.0.3")),
            ("5.1.13", Some("6.0.12")),
            ("6.0.12", None),
            ("6.1.6", None),
            ("7.0.3", None),
            ("7.1.0", None),
        ] {
            match (advisory(version), floor) {
                (Some(text), Some(floor)) => {
                    assert!(text.contains(floor), "{version}: {text}");
                }
                (None, None) => {}
                (got, want) => panic!("{version}: got {got:?}, want floor {want:?}"),
            }
        }
    }

    #[test]
    fn invalid_bool_is_invalid() {
        let mut vars = valid_legacy();
        vars.insert("REDMINE_MCP_READ_ONLY".to_string(), "maybe".to_string());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_READ_ONLY",
                ..
            }
        ));
    }

    #[test]
    fn api_key_file_is_read_and_trimmed() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("ruprogress-mcp-test-key-{}", std::process::id()));
        std::fs::write(&path, "file-key\n").expect("write temp key file");
        let mut vars = map(&[("REDMINE_URL", "https://redmine.example.com")]);
        vars.insert(
            "REDMINE_API_KEY_FILE".to_string(),
            path.to_string_lossy().into_owned(),
        );
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert!(matches!(config.auth, AuthMode::Legacy { .. }));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn no_config_error_message_contains_a_secret_value() {
        const SECRET: &str = "super-secret-value-xyz";
        let mut vars = valid_legacy();
        // Conflict path still touches the secret getter; make sure the
        // error text never contains either value.
        vars.insert("REDMINE_API_KEY".to_string(), SECRET.to_string());
        vars.insert("REDMINE_API_KEY_FILE".to_string(), "/tmp/other".to_string());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(!format!("{err}").contains(SECRET));

        vars.remove("REDMINE_API_KEY_FILE");
        vars.insert("REDMINE_MCP_READ_ONLY".to_string(), "maybe".to_string());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(!format!("{err}").contains(SECRET));
    }

    #[test]
    fn redacted_summary_never_contains_the_api_key() {
        const SECRET: &str = "super-secret-value-xyz";
        let mut vars = valid_legacy();
        vars.insert("REDMINE_API_KEY".to_string(), SECRET.to_string());
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        let summary = config.redacted_summary().to_string();
        assert!(!summary.contains(SECRET));
        assert!(summary.contains("redmine.example.com"));
    }

    // --- custom-field autofill -------------------------------------------

    #[test]
    fn autofill_required_custom_fields_defaults_to_false() {
        let config = Config::from_map(&valid_legacy(), TransportKind::Stdio).expect("valid");
        assert!(!config.custom_fields.autofill_required);
        assert!(config.custom_fields.defaults.is_empty());
    }

    #[test]
    fn required_custom_field_defaults_accepts_string_and_array_values() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS".to_string(),
            r#"{"Department": "Engineering", "Tags": ["a", "b"]}"#.to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("valid");
        assert_eq!(
            config.custom_fields.defaults.get("Department"),
            Some(&CustomFieldDefaultValue::Single("Engineering".to_string()))
        );
        assert_eq!(
            config.custom_fields.defaults.get("Tags"),
            Some(&CustomFieldDefaultValue::Multiple(vec![
                "a".to_string(),
                "b".to_string()
            ]))
        );
    }

    #[test]
    fn required_custom_field_defaults_rejects_invalid_json() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS".to_string(),
            "not json".to_string(),
        );
        assert!(matches!(
            Config::from_map(&vars, TransportKind::Stdio),
            Err(ConfigError::Invalid {
                var: "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS",
                ..
            })
        ));
    }

    #[test]
    fn required_custom_field_defaults_rejects_a_top_level_array() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS".to_string(),
            r#"["Department"]"#.to_string(),
        );
        assert!(matches!(
            Config::from_map(&vars, TransportKind::Stdio),
            Err(ConfigError::Invalid {
                var: "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS",
                ..
            })
        ));
    }

    #[test]
    fn required_custom_field_defaults_rejects_a_nested_object_value() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS".to_string(),
            r#"{"Department": {"nested": true}}"#.to_string(),
        );
        assert!(matches!(
            Config::from_map(&vars, TransportKind::Stdio),
            Err(ConfigError::Invalid {
                var: "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS",
                ..
            })
        ));
    }

    #[test]
    fn required_custom_field_defaults_rejects_a_numeric_value() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS".to_string(),
            r#"{"Department": 42}"#.to_string(),
        );
        assert!(matches!(
            Config::from_map(&vars, TransportKind::Stdio),
            Err(ConfigError::Invalid {
                var: "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS",
                ..
            })
        ));
    }

    #[test]
    fn required_custom_field_defaults_rejects_an_empty_object() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS".to_string(),
            "{}".to_string(),
        );
        assert!(matches!(
            Config::from_map(&vars, TransportKind::Stdio),
            Err(ConfigError::Invalid {
                var: "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS",
                ..
            })
        ));
    }

    #[test]
    fn required_custom_field_defaults_empty_string_is_unset_not_an_error() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS".to_string(),
            String::new(),
        );
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("valid");
        assert!(config.custom_fields.defaults.is_empty());
    }

    #[test]
    fn required_custom_field_defaults_without_autofill_is_accepted() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS".to_string(),
            r#"{"Department": "Engineering"}"#.to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("valid");
        assert!(!config.custom_fields.autofill_required);
        assert!(!config.custom_fields.defaults.is_empty());
    }

    #[test]
    fn no_config_error_message_from_custom_field_defaults_contains_the_configured_value() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS".to_string(),
            r#"{"Very Secret Field Name": 42}"#.to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(!format!("{err}").contains("Very Secret Field Name"));
    }

    #[test]
    fn redacted_summary_reports_the_autofill_flag_and_defaults_count_but_not_their_contents() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_AUTOFILL_REQUIRED_CUSTOM_FIELDS".to_string(),
            "true".to_string(),
        );
        vars.insert(
            "REDMINE_REQUIRED_CUSTOM_FIELD_DEFAULTS".to_string(),
            r#"{"Cost Centre": "12345-secret"}"#.to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("valid");
        let summary = config.redacted_summary();
        assert_eq!(summary["autofill_required_custom_fields"], true);
        assert_eq!(summary["required_custom_field_defaults_count"], 1);
        let rendered = summary.to_string();
        assert!(!rendered.contains("Cost Centre"));
        assert!(!rendered.contains("12345-secret"));
    }

    // --- HTTP transport -------------------------------------------------

    /// `valid_legacy()` plus the given HTTP-transport overrides, parsed as
    /// `TransportKind::Http`.
    fn http(pairs: &[(&str, &str)]) -> Result<HttpConfig, ConfigError> {
        let mut vars = valid_legacy();
        // These tests exercise HTTP parsing, not the exposure guard, which
        // has its own tests above.
        vars.insert(
            "REDMINE_MCP_ALLOW_UNAUTHENTICATED_NETWORK".to_string(),
            "true".to_string(),
        );
        for (k, v) in pairs {
            vars.insert((*k).to_string(), (*v).to_string());
        }
        Config::from_map(&vars, TransportKind::Http).map(|c| match c.transport {
            TransportConfig::Http(h) => *h,
            TransportConfig::Stdio => panic!("asked for http, got stdio"),
        })
    }

    #[test]
    fn http_defaults_to_loopback_port_8000() {
        let cfg = http(&[]).expect("defaults should be valid");
        assert_eq!(cfg.bind.to_string(), "127.0.0.1:8000");
        assert_eq!(cfg.mcp_path, "/mcp");
        assert_eq!(cfg.allowed_hosts, ["localhost", "127.0.0.1", "::1"]);
        assert!(
            cfg.allowed_origins.is_empty(),
            "unexpected allowed origins: {:?}",
            cfg.allowed_origins
        );
        assert_eq!(cfg.max_request_body_bytes, 4 * 1024 * 1024);
        assert_eq!(cfg.health_ttl, Duration::from_secs(30));
    }

    #[test]
    fn server_host_hostname_is_invalid() {
        let err = http(&[("SERVER_HOST", "example.com")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "SERVER_HOST",
                ..
            }
        ));
    }

    #[test]
    fn server_port_zero_is_invalid() {
        let err = http(&[("SERVER_PORT", "0")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "SERVER_PORT",
                ..
            }
        ));
    }

    #[test]
    fn server_port_non_numeric_is_invalid() {
        let err = http(&[("SERVER_PORT", "eighty")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "SERVER_PORT",
                ..
            }
        ));
    }

    #[test]
    fn loopback_bind_without_a_host_policy_is_ok() {
        let cfg = http(&[("SERVER_HOST", "::1")]).expect("loopback should be derivable");
        assert_eq!(cfg.allowed_hosts, ["localhost", "127.0.0.1", "::1"]);
    }

    #[test]
    fn non_loopback_bind_without_a_host_policy_is_missing_public_host() {
        let err = http(&[("SERVER_HOST", "0.0.0.0")]).unwrap_err();
        let ConfigError::Missing {
            var: "PUBLIC_HOST",
            because,
        } = err
        else {
            panic!("expected Missing PUBLIC_HOST, got {err:?}");
        };
        // The message is the primary documentation for this failure, so it
        // must name both escape hatches.
        assert!(because.contains("REDMINE_MCP_ALLOWED_HOSTS"));
        assert!(because.contains('*'));
    }

    #[test]
    fn public_host_alone_is_added_port_agnostically() {
        let cfg = http(&[
            ("SERVER_HOST", "0.0.0.0"),
            ("PUBLIC_HOST", "mcp.example.com"),
        ])
        .expect("PUBLIC_HOST should make the allowlist derivable");
        // Bare, not `mcp.example.com:8000`: a port-less entry matches any port
        // in rmcp, so adding both would make the qualified one decorative.
        assert!(cfg.allowed_hosts.iter().any(|h| h == "mcp.example.com"));
        assert!(
            !cfg.allowed_hosts
                .iter()
                .any(|h| h.starts_with("mcp.example.com:"))
        );
    }

    #[test]
    fn public_port_pins_the_public_host_entry_to_that_port() {
        let cfg = http(&[
            ("SERVER_HOST", "0.0.0.0"),
            ("PUBLIC_HOST", "mcp.example.com"),
            ("PUBLIC_PORT", "443"),
        ])
        .expect("should be valid");
        assert!(cfg.allowed_hosts.iter().any(|h| h == "mcp.example.com:443"));
        // The unqualified entry must be absent, or the port restricts nothing.
        assert!(!cfg.allowed_hosts.iter().any(|h| h == "mcp.example.com"));
    }

    #[test]
    fn a_malformed_public_host_is_invalid() {
        let err = http(&[("SERVER_HOST", "0.0.0.0"), ("PUBLIC_HOST", "not a host")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "PUBLIC_HOST",
                ..
            }
        ));
    }

    #[test]
    fn public_port_without_public_host_is_conflict() {
        let err = http(&[("PUBLIC_PORT", "443")]).unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));
    }

    #[test]
    fn allowed_hosts_star_disables_validation_and_yields_an_empty_list() {
        // PUBLIC_HOST is required here even though REDMINE_MCP_ALLOWED_HOSTS=*
        // bypasses parse_allowed_hosts's own PUBLIC_HOST requirement:
        // public_base still needs an origin to build /files/{uuid} URLs from.
        let cfg = http(&[
            ("SERVER_HOST", "0.0.0.0"),
            ("REDMINE_MCP_ALLOWED_HOSTS", "*"),
            ("PUBLIC_HOST", "mcp.example.com"),
        ])
        .expect("the explicit opt-out should be accepted");
        assert!(
            cfg.allowed_hosts.is_empty(),
            "unexpected allowed hosts: {:?}",
            cfg.allowed_hosts
        );
    }

    /// The invariant the whole derivation exists for: rmcp reads an empty
    /// `allowed_hosts` as *allow every host*, so no input other than an
    /// explicit `*` may produce one.
    #[test]
    fn the_host_allowlist_is_never_empty_unless_star_was_asked_for() {
        let inputs: &[&[(&str, &str)]] = &[
            &[],
            &[("SERVER_HOST", "::1")],
            &[("SERVER_HOST", "0.0.0.0"), ("PUBLIC_HOST", "a.example.com")],
            &[("REDMINE_MCP_ALLOWED_HOSTS", "a.example.com")],
            // Present but empty after parsing: the case that must not quietly
            // become "unset", and must certainly not become "allow all".
            &[("REDMINE_MCP_ALLOWED_HOSTS", " , ")],
            &[("REDMINE_MCP_ALLOWED_HOSTS", ",")],
            &[("REDMINE_MCP_ALLOWED_HOSTS", "   ")],
        ];
        for input in inputs {
            // Refusing to start is the other acceptable answer.
            if let Ok(cfg) = http(input) {
                assert!(
                    !cfg.allowed_hosts.is_empty(),
                    "{input:?} produced an empty allowlist, which disables Host validation"
                );
            }
        }
    }

    #[test]
    fn an_allowlist_that_is_set_but_empty_is_invalid_rather_than_ignored() {
        for value in [" , ", ",", "   "] {
            assert!(
                matches!(
                    http(&[("REDMINE_MCP_ALLOWED_HOSTS", value)]),
                    Err(ConfigError::Invalid {
                        var: "REDMINE_MCP_ALLOWED_HOSTS",
                        ..
                    })
                ),
                "{value:?} should be rejected"
            );
            assert!(
                matches!(
                    http(&[("REDMINE_MCP_ALLOWED_ORIGINS", value)]),
                    Err(ConfigError::Invalid {
                        var: "REDMINE_MCP_ALLOWED_ORIGINS",
                        ..
                    })
                ),
                "{value:?} should be rejected"
            );
        }
    }

    #[test]
    fn star_mixed_with_specific_hosts_is_invalid() {
        let err = http(&[("REDMINE_MCP_ALLOWED_HOSTS", "a.example.com,*")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_ALLOWED_HOSTS",
                ..
            }
        ));
    }

    #[test]
    fn a_malformed_allowed_hosts_entry_is_invalid() {
        let err = http(&[("REDMINE_MCP_ALLOWED_HOSTS", "not a host")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_ALLOWED_HOSTS",
                ..
            }
        ));
    }

    #[test]
    fn public_host_with_userinfo_is_invalid() {
        // Both paths: derived allowlist (validate_authority) and
        // explicit allowlist, where PUBLIC_HOST is only validated by
        // parse_public_base.
        for host in [
            "user:pass@mcp.example.com",
            "user@mcp.example.com",
            ":pass@mcp.example.com",
        ] {
            for extra in [
                vec![("SERVER_HOST", "0.0.0.0"), ("PUBLIC_HOST", host)],
                vec![
                    ("SERVER_HOST", "0.0.0.0"),
                    ("REDMINE_MCP_ALLOWED_HOSTS", "mcp.example.com"),
                    ("PUBLIC_HOST", host),
                ],
                vec![
                    ("SERVER_HOST", "0.0.0.0"),
                    ("REDMINE_MCP_ALLOWED_HOSTS", "*"),
                    ("PUBLIC_HOST", host),
                ],
            ] {
                let err = http(&extra).unwrap_err();
                assert!(
                    matches!(
                        err,
                        ConfigError::Invalid {
                            var: "PUBLIC_HOST",
                            ..
                        }
                    ),
                    "{host} must be rejected"
                );
                assert!(
                    !format!("{err:?}").contains("pass"),
                    "the error must not echo embedded credentials"
                );
            }
        }
    }

    #[test]
    fn allowed_hosts_entry_with_userinfo_is_invalid() {
        for host in [
            "user:pass@mcp.example.com",
            "user@mcp.example.com",
            ":pass@mcp.example.com",
        ] {
            let err = http(&[
                ("REDMINE_MCP_ALLOWED_HOSTS", host),
                ("PUBLIC_HOST", "mcp.example.com"),
            ])
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_MCP_ALLOWED_HOSTS",
                        ..
                    }
                ),
                "{host} must be rejected"
            );
            assert!(
                !format!("{err:?}").contains("pass"),
                "the error must not echo embedded credentials"
            );
        }
    }

    #[test]
    fn allowed_origins_with_userinfo_is_invalid() {
        for origin in [
            "https://user:pass@app.example.com",
            "https://user@app.example.com",
            "https://:pass@app.example.com",
            // Single-slash form: still credential-bearing, and the
            // no-scheme error must not echo it.
            "https:/user:pass@app.example.com",
            // Empty-authority forms: an authority-segment check sees
            // no `@`, yet the entry is stored and boot-logged verbatim.
            "https:///user:pass@app.example.com",
            "https:////user:pass@app.example.com",
            "https://?user:pass@app.example.com",
            "https://#user:pass@app.example.com",
            "x://https://user:pass@app.example.com",
        ] {
            let err = http(&[("REDMINE_MCP_ALLOWED_ORIGINS", origin)]).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_MCP_ALLOWED_ORIGINS",
                        ..
                    }
                ),
                "{origin} must be rejected"
            );
            assert!(
                !format!("{err:?}").contains("pass"),
                "the error must not echo embedded credentials"
            );
        }
    }

    #[test]
    fn allowed_origins_must_be_bare_origins() {
        // A path/query/fragment (or non-http scheme) can never match a
        // browser Origin, and the entry is boot-logged verbatim, so a
        // credential-bearing form must be rejected without echo.
        for origin in [
            "https://app.example.com/cb",
            "https://app.example.com/cb?token=SECRET",
            "https://app.example.com/@user:pass",
            "https://app.example.com/#frag",
            "ftp://app.example.com",
            "https://app.example.com:99999",
            // URL normalization must not launder a credential path into
            // a bare origin: dot segments and backslash separators.
            "https://app.example.com/SECRET/..",
            "https://app.example.com/user:pass/..",
            "https://app.example.com\\SECRET",
            "https://app.example.com/%2e%2e/SECRET",
        ] {
            let err = http(&[("REDMINE_MCP_ALLOWED_ORIGINS", origin)]).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_MCP_ALLOWED_ORIGINS",
                        ..
                    }
                ),
                "{origin} must be rejected"
            );
            assert!(
                !format!("{err:?}").contains("SECRET") && !format!("{err:?}").contains("pass"),
                "the error must not echo the entry"
            );
        }
        // A trailing slash is the bare origin and stays accepted;
        // entries are stored canonicalised, as a browser Origin is.
        let cfg = http(&[("REDMINE_MCP_ALLOWED_ORIGINS", "https://app.example.com/")])
            .expect("trailing slash should be valid");
        assert_eq!(cfg.allowed_origins, ["https://app.example.com"]);
        let cfg = http(&[("REDMINE_MCP_ALLOWED_ORIGINS", "HTTPS://APP.EXAMPLE.COM:443")])
            .expect("non-canonical origin should be valid");
        assert_eq!(cfg.allowed_origins, ["https://app.example.com"]);
    }

    #[test]
    fn public_host_must_be_a_bare_authority_even_with_explicit_allowlist() {
        // With REDMINE_MCP_ALLOWED_HOSTS set, PUBLIC_HOST bypasses the
        // derived-allowlist validation; a path/query/fragment form would
        // be emitted to clients in /files/{uuid} URIs.
        for host in [
            "mcp.example.com/SECRET/",
            "mcp.example.com?token=SECRET",
            "mcp.example.com#frag",
            "mcp.example.com:99999",
        ] {
            let err = http(&[
                ("SERVER_HOST", "0.0.0.0"),
                ("REDMINE_MCP_ALLOWED_HOSTS", "mcp.example.com"),
                ("PUBLIC_HOST", host),
            ])
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "PUBLIC_HOST",
                        ..
                    }
                ),
                "{host} must be rejected"
            );
            assert!(
                !format!("{err:?}").contains("SECRET"),
                "the error must not echo the value"
            );
        }
    }

    #[test]
    fn redmine_and_public_urls_reject_query_and_fragment() {
        // Both values are emitted to clients (discovery issuer/endpoints,
        // rewritten content_urls); a query/fragment can carry a secret
        // and is never meaningful there.
        for suffix in ["/?token=SECRET", "/#SECRET", "/redmine?token=SECRET"] {
            let vars = map(&[
                ("REDMINE_URL", &format!("https://example.com{suffix}")),
                ("REDMINE_API_KEY", "k"),
            ]);
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_URL",
                        ..
                    }
                ),
                "REDMINE_URL{suffix} must be rejected"
            );
            assert!(!format!("{err:?}").contains("SECRET"));

            let mut vars = valid_legacy();
            vars.insert(
                "REDMINE_PUBLIC_URL".to_string(),
                format!("https://public.example.com{suffix}"),
            );
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_PUBLIC_URL",
                        ..
                    }
                ),
                "REDMINE_PUBLIC_URL{suffix} must be rejected"
            );
            assert!(!format!("{err:?}").contains("SECRET"));
        }
    }

    #[test]
    fn config_urls_reject_empty_and_zero_ports() {
        // URL parsing normalises a present-but-empty port to
        // unspecified; it must still be rejected on every config URL.
        for suffix in [":", ":0"] {
            let vars = map(&[
                ("REDMINE_URL", &format!("https://example.com{suffix}")),
                ("REDMINE_API_KEY", "k"),
            ]);
            assert!(
                matches!(
                    Config::from_map(&vars, TransportKind::Stdio).unwrap_err(),
                    ConfigError::Invalid {
                        var: "REDMINE_URL",
                        ..
                    }
                ),
                "REDMINE_URL port {suffix:?} must be rejected"
            );
            let mut vars = valid_legacy();
            vars.insert(
                "REDMINE_PUBLIC_URL".to_string(),
                format!("https://public.example.com{suffix}"),
            );
            assert!(
                matches!(
                    Config::from_map(&vars, TransportKind::Stdio).unwrap_err(),
                    ConfigError::Invalid {
                        var: "REDMINE_PUBLIC_URL",
                        ..
                    }
                ),
                "REDMINE_PUBLIC_URL port {suffix:?} must be rejected"
            );
            let mut vars = valid_oauth();
            vars.insert(
                "REDMINE_MCP_BASE_URL".to_string(),
                format!("https://mcp.example.com{suffix}"),
            );
            assert!(
                matches!(
                    Config::from_map(&vars, TransportKind::Http).unwrap_err(),
                    ConfigError::Invalid {
                        var: "REDMINE_MCP_BASE_URL",
                        ..
                    }
                ),
                "REDMINE_MCP_BASE_URL port {suffix:?} must be rejected"
            );
        }
    }

    #[test]
    fn public_host_bare_ipv6_and_double_port() {
        let cfg = http(&[
            ("SERVER_HOST", "0.0.0.0"),
            ("REDMINE_MCP_ALLOWED_HOSTS", "mcp.example.com"),
            ("PUBLIC_HOST", "::1"),
        ])
        .expect("bare IPv6 PUBLIC_HOST should be valid");
        assert_eq!(cfg.public_base.as_str(), "http://[::1]/");
        let err = http(&[
            ("SERVER_HOST", "0.0.0.0"),
            ("PUBLIC_HOST", "mcp.example.com:8443"),
            ("PUBLIC_PORT", "443"),
        ])
        .unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }), "{err:?}");
        // A bare IPv6 PUBLIC_HOST is portless, so PUBLIC_PORT pins it
        // instead of conflicting, in both allowlist paths.
        let cfg = http(&[
            ("SERVER_HOST", "0.0.0.0"),
            ("PUBLIC_HOST", "::1"),
            ("PUBLIC_PORT", "443"),
        ])
        .expect("bare IPv6 with PUBLIC_PORT should be valid");
        assert!(cfg.allowed_hosts.iter().any(|h| h == "[::1]:443"));
        let cfg = http(&[
            ("SERVER_HOST", "0.0.0.0"),
            ("PUBLIC_HOST", "0:0:0:0:0:0:0:1"),
            ("PUBLIC_PORT", "443"),
        ])
        .expect("non-canonical IPv6 with PUBLIC_PORT should be valid");
        assert!(cfg.allowed_hosts.iter().any(|h| h == "[::1]:443"));
        assert_eq!(cfg.public_base.as_str(), "https://[::1]/");
        // Signed standalone ports reject like authority ports.
        assert!(http(&[("SERVER_PORT", "+443")]).is_err());
        assert!(
            http(&[
                ("SERVER_HOST", "0.0.0.0"),
                ("PUBLIC_HOST", "mcp.example.com"),
                ("PUBLIC_PORT", "+443"),
            ])
            .is_err()
        );
        // Non-canonical IP allowlist entries store canonicalised.
        let cfg = http(&[("REDMINE_MCP_ALLOWED_HOSTS", "[0:0:0:0:0:0:0:1]:8443")])
            .expect("IP allowlist should be valid");
        assert_eq!(cfg.allowed_hosts, ["[::1]:8443"]);
        // IPv4-mapped IPv6 stores in WHATWG form, as candidates carry it.
        let cfg = http(&[("REDMINE_MCP_ALLOWED_HOSTS", "[::ffff:127.0.0.1]:8443")])
            .expect("mapped IPv6 allowlist should be valid");
        assert_eq!(cfg.allowed_hosts, ["[::ffff:7f00:1]:8443"]);
        // Non-canonical IPv4 spellings reject, never store unmatchable.
        assert!(http(&[("REDMINE_MCP_ALLOWED_HOSTS", "127.000.0.1")]).is_err());
        assert!(http(&[("REDMINE_MCP_ALLOWED_HOSTS", "0x7f000001")]).is_err());
        assert!(http(&[("SERVER_HOST", "0.0.0.0"), ("PUBLIC_HOST", "0x08080808"),]).is_err());
        for host in ["127.0.0.1.", "example.123", "0x"] {
            assert!(
                http(&[("REDMINE_MCP_ALLOWED_HOSTS", host)]).is_err(),
                "{host} must be rejected"
            );
            assert!(
                http(&[("SERVER_HOST", "0.0.0.0"), ("PUBLIC_HOST", host)]).is_err(),
                "PUBLIC_HOST {host} must be rejected"
            );
        }
    }

    #[test]
    fn public_scheme_error_does_not_echo_the_value() {
        let err = http(&[("PUBLIC_SCHEME", "user:pass@host")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "PUBLIC_SCHEME",
                ..
            }
        ));
        assert!(!format!("{err:?}").contains("pass"));
    }

    #[test]
    fn host_surfaces_reject_malformed_ports_and_secret_bearing_hosts() {
        // A malformed/empty port must not widen to match-any-port, and a
        // sub-delim host suffix must not launder a secret into stored,
        // boot-logged, or client-emitted values.
        for host in [
            "mcp.example.com:99999",
            "mcp.example.com:abc",
            "mcp.example.com:",
            "mcp.example.com:0",
            ":443",
            "mcp.example.com;token=SECRET",
            "*.example.com",
            "mcp..example.com",
            "-mcp.example.com",
            "[::1];token=SECRET",
            "[::1]junk:443",
            "[example.com];token=SECRET",
            "mcp.example.com:+443",
        ] {
            let err = http(&[
                ("REDMINE_MCP_ALLOWED_HOSTS", host),
                ("PUBLIC_HOST", "mcp.example.com"),
            ])
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_MCP_ALLOWED_HOSTS",
                        ..
                    }
                ),
                "{host} must be rejected"
            );
            assert!(!format!("{err:?}").contains("SECRET"));
        }
        for origin in [
            "https://app.example.com:",
            "https://app.example.com:/",
            "https://app.example.com:0",
            "https://app.example.com;token=SECRET",
            "https://app.example.com%3Btoken%3DSECRET",
            "https://*.example.com",
        ] {
            let err = http(&[("REDMINE_MCP_ALLOWED_ORIGINS", origin)]).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_MCP_ALLOWED_ORIGINS",
                        ..
                    }
                ),
                "{origin} must be rejected"
            );
            assert!(!format!("{err:?}").contains("SECRET"));
        }
        // PUBLIC_HOST and the three config URLs share the grammar.
        let err = http(&[
            ("SERVER_HOST", "0.0.0.0"),
            ("REDMINE_MCP_ALLOWED_HOSTS", "mcp.example.com"),
            ("PUBLIC_HOST", "mcp.example.com;token=SECRET"),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "PUBLIC_HOST",
                ..
            }
        ));
        assert!(!format!("{err:?}").contains("SECRET"));
        for (var, url) in [
            ("REDMINE_URL", "https://example.com;token=SECRET"),
            (
                "REDMINE_PUBLIC_URL",
                "https://public.example.com;token=SECRET",
            ),
        ] {
            let mut vars = valid_legacy();
            vars.insert(var.to_string(), url.to_string());
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            assert!(
                matches!(err, ConfigError::Invalid { var: v, .. } if v == var),
                "{var} secret host must be rejected"
            );
            assert!(!format!("{err:?}").contains("SECRET"));
        }
        let mut vars = valid_oauth();
        vars.insert(
            "REDMINE_MCP_BASE_URL".to_string(),
            "https://mcp.example.com;token=SECRET".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_BASE_URL",
                ..
            }
        ));
        assert!(!format!("{err:?}").contains("SECRET"));
    }

    #[test]
    fn mcp_path_rejects_non_path_characters() {
        for bad in [
            "/mcp\\SECRET",
            "/mcp\"SECRET",
            "/mcp\u{1b}[31m",
            "/mcp\u{7f}",
            "/%2e%2e/mcp",
            "/mcp/%2E%2E",
            "/mcp/%zz",
            "/mcp%2",
            "/mcp%+2",
            "/mcp%2/x",
            "/mcp//x",
            "/mcp//",
            "/mcp/./x",
        ] {
            let err = http(&[("FASTMCP_STREAMABLE_HTTP_PATH", bad)]).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "FASTMCP_STREAMABLE_HTTP_PATH",
                        ..
                    }
                ),
                "{bad:?} must be rejected"
            );
            assert!(!format!("{err:?}").contains("SECRET"));
        }
    }

    #[test]
    fn the_null_origin_is_invalid() {
        let err = http(&[("REDMINE_MCP_ALLOWED_ORIGINS", "null")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_ALLOWED_ORIGINS",
                ..
            }
        ));
    }

    #[test]
    fn allowed_hosts_replaces_the_derived_list_entirely() {
        // PUBLIC_HOST is required here for the same reason as above.
        let cfg = http(&[
            ("SERVER_HOST", "0.0.0.0"),
            (
                "REDMINE_MCP_ALLOWED_HOSTS",
                "a.example.com, b.example.com:9000",
            ),
            ("PUBLIC_HOST", "a.example.com"),
        ])
        .expect("should be valid");
        assert_eq!(cfg.allowed_hosts, ["a.example.com", "b.example.com:9000"]);
    }

    #[test]
    fn allowed_origins_star_is_invalid() {
        let err = http(&[("REDMINE_MCP_ALLOWED_ORIGINS", "*")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_ALLOWED_ORIGINS",
                ..
            }
        ));
    }

    #[test]
    fn allowed_origins_without_a_scheme_is_invalid() {
        let err = http(&[("REDMINE_MCP_ALLOWED_ORIGINS", "app.example.com")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_ALLOWED_ORIGINS",
                ..
            }
        ));
    }

    #[test]
    fn allowed_origins_parse_as_a_trimmed_list() {
        let cfg = http(&[(
            "REDMINE_MCP_ALLOWED_ORIGINS",
            "https://app.example.com, http://localhost:5173",
        )])
        .expect("should be valid");
        assert_eq!(
            cfg.allowed_origins,
            ["https://app.example.com", "http://localhost:5173"]
        );
    }

    #[test]
    fn mcp_path_must_be_an_absolute_multi_segment_path() {
        for bad in ["mcp", "/", "/a/../b", "/mcp?x=1", "/mcp#f", "/m cp"] {
            let Err(err) = http(&[("FASTMCP_STREAMABLE_HTTP_PATH", bad)]) else {
                panic!("{bad:?} should be rejected");
            };
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "FASTMCP_STREAMABLE_HTTP_PATH",
                        ..
                    }
                ),
                "{bad:?} produced {err:?}"
            );
        }
        let cfg = http(&[("FASTMCP_STREAMABLE_HTTP_PATH", "/api/mcp")]).expect("should be valid");
        assert_eq!(cfg.mcp_path, "/api/mcp");
        // A single trailing slash stays valid; interior empty segments
        // (`/mcp//x`, pinned above) do not.
        let cfg = http(&[("FASTMCP_STREAMABLE_HTTP_PATH", "/mcp/")]).expect("should be valid");
        assert_eq!(cfg.mcp_path, "/mcp/");
    }

    #[test]
    fn max_request_body_bytes_is_range_checked() {
        assert!(http(&[("REDMINE_MCP_MAX_REQUEST_BODY_BYTES", "512")]).is_err());
        assert!(http(&[("REDMINE_MCP_MAX_REQUEST_BODY_BYTES", "134217728")]).is_err());
        let ceiling = MAX_HTTP_REQUEST_BODY_BYTES.to_string();
        let cfg = http(&[("REDMINE_MCP_MAX_REQUEST_BODY_BYTES", &ceiling)]).expect("ceiling");
        assert_eq!(cfg.max_request_body_bytes, MAX_HTTP_REQUEST_BODY_BYTES);
        let over = (MAX_HTTP_REQUEST_BODY_BYTES + 1).to_string();
        let err = http(&[("REDMINE_MCP_MAX_REQUEST_BODY_BYTES", &over)]).expect_err("ceiling + 1");
        assert!(
            matches!(&err, ConfigError::Invalid { expected, .. } if expected.contains(&ceiling)),
            "{err:?}"
        );
        assert!(http(&[("REDMINE_MCP_MAX_REQUEST_BODY_BYTES", "lots")]).is_err());
        let cfg = http(&[("REDMINE_MCP_MAX_REQUEST_BODY_BYTES", "65536")]).expect("in range");
        assert_eq!(cfg.max_request_body_bytes, 65536);
    }

    #[test]
    fn health_ttl_is_range_checked_and_zero_is_allowed() {
        assert!(http(&[("HEALTH_INTROSPECTION_TTL_SECONDS", "3601")]).is_err());
        assert!(http(&[("HEALTH_INTROSPECTION_TTL_SECONDS", "soon")]).is_err());
        let cfg = http(&[("HEALTH_INTROSPECTION_TTL_SECONDS", "0")]).expect("0 disables caching");
        assert_eq!(cfg.health_ttl, Duration::ZERO);
    }

    #[test]
    fn legacy_per_user_is_accepted_on_http_and_rejected_on_stdio() {
        let vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_AUTH_MODE", "legacy-per-user"),
            ("REDMINE_PER_USER_TRUST_PROXY", "true"),
        ]);
        let config = Config::from_map(&vars, TransportKind::Http).expect("http should accept it");
        assert!(matches!(config.auth, AuthMode::LegacyPerUser { .. }));
        assert!(matches!(
            Config::from_map(&vars, TransportKind::Stdio),
            Err(ConfigError::Conflict { .. })
        ));
    }

    // --- Unauthenticated network exposure guard -------------------------

    #[test]
    fn non_loopback_legacy_http_without_the_var_is_missing() {
        let vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_API_KEY", "test-key"),
            ("SERVER_HOST", "0.0.0.0"),
            ("PUBLIC_HOST", "mcp.example.com"),
        ]);
        let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing {
                var: "REDMINE_MCP_ALLOW_UNAUTHENTICATED_NETWORK",
                ..
            }
        ));
    }

    #[test]
    fn non_loopback_legacy_http_with_the_var_true_succeeds() {
        let mut vars = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_API_KEY", "test-key"),
            ("SERVER_HOST", "0.0.0.0"),
            ("PUBLIC_HOST", "mcp.example.com"),
        ]);
        vars.insert(
            "REDMINE_MCP_ALLOW_UNAUTHENTICATED_NETWORK".to_string(),
            "true".to_string(),
        );
        let config =
            Config::from_map(&vars, TransportKind::Http).expect("accepted risk should start");
        assert!(matches!(config.auth, AuthMode::Legacy { .. }));
    }

    #[test]
    fn non_loopback_legacy_http_with_a_truthy_but_not_exact_true_value_still_refuses() {
        for value in ["1", "yes", "True"] {
            let mut vars = map(&[
                ("REDMINE_URL", "https://redmine.example.com"),
                ("REDMINE_API_KEY", "test-key"),
                ("SERVER_HOST", "0.0.0.0"),
                ("PUBLIC_HOST", "mcp.example.com"),
            ]);
            vars.insert(
                "REDMINE_MCP_ALLOW_UNAUTHENTICATED_NETWORK".to_string(),
                value.to_string(),
            );
            let err = Config::from_map(&vars, TransportKind::Http).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Missing {
                        var: "REDMINE_MCP_ALLOW_UNAUTHENTICATED_NETWORK",
                        ..
                    }
                ),
                "{value:?} should not satisfy the gate, got {err:?}"
            );
        }
    }

    #[test]
    fn loopback_legacy_http_succeeds_without_the_var() {
        let config = Config::from_map(&valid_legacy(), TransportKind::Http).expect("valid");
        assert!(matches!(config.auth, AuthMode::Legacy { .. }));
    }

    #[test]
    fn stdio_legacy_is_unaffected_by_a_non_loopback_server_host() {
        let mut vars = valid_legacy();
        vars.insert("SERVER_HOST".to_string(), "0.0.0.0".to_string());
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("stdio has no bind");
        assert!(matches!(config.auth, AuthMode::Legacy { .. }));
    }

    #[test]
    fn legacy_per_user_and_oauth_on_a_non_loopback_bind_succeed_without_the_var() {
        let per_user = map(&[
            ("REDMINE_URL", "https://redmine.example.com"),
            ("REDMINE_AUTH_MODE", "legacy-per-user"),
            ("REDMINE_PER_USER_TRUST_PROXY", "true"),
            ("SERVER_HOST", "0.0.0.0"),
            ("PUBLIC_HOST", "mcp.example.com"),
        ]);
        let config = Config::from_map(&per_user, TransportKind::Http).expect("valid");
        assert!(matches!(config.auth, AuthMode::LegacyPerUser { .. }));

        let mut oauth = valid_oauth();
        oauth.insert("SERVER_HOST".to_string(), "0.0.0.0".to_string());
        oauth.insert("PUBLIC_HOST".to_string(), "mcp.example.com".to_string());
        let config = Config::from_map(&oauth, TransportKind::Http).expect("valid");
        assert!(matches!(config.auth, AuthMode::OAuth(_)));
    }

    #[test]
    fn redacted_summary_reports_the_transport_but_still_no_secret() {
        const SECRET: &str = "super-secret-value-xyz";
        let mut vars = valid_legacy();
        vars.insert("REDMINE_API_KEY".to_string(), SECRET.to_string());
        let config = Config::from_map(&vars, TransportKind::Http).expect("should be valid");
        let summary = config.redacted_summary();
        assert!(!summary.to_string().contains(SECRET));
        assert_eq!(summary["transport"]["kind"], "http");
        assert_eq!(summary["transport"]["bind"], "127.0.0.1:8000");
        assert_eq!(summary["transport"]["mcp_path"], "/mcp");

        let stdio = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert_eq!(
            stdio.redacted_summary()["transport"],
            json!({"kind": "stdio"})
        );
    }

    // --- Attachment config -------------------------------------------------

    #[test]
    fn attachments_default_to_a_temp_dir_with_sensible_caps() {
        let config =
            Config::from_map(&valid_legacy(), TransportKind::Stdio).expect("should be valid");
        let a = &config.attachments;
        assert_eq!(
            a.dir,
            std::env::temp_dir().join("ruprogress-mcp-attachments")
        );
        assert_eq!(a.max_download_bytes, 200 * 1024 * 1024);
        assert_eq!(a.store_max_bytes, 2 * 1024 * 1024 * 1024);
        assert!(a.auto_cleanup_enabled);
        assert_eq!(a.cleanup_interval, Duration::from_mins(15));
        assert_eq!(a.expires_after, Duration::from_hours(1));
        assert!(
            a.upload_file_roots.is_empty(),
            "unexpected upload_file_roots: {:?}",
            a.upload_file_roots
        );
        assert!(!a.expose_admin_tools);
        assert!(a.public_url_rewrite.is_none());
    }

    #[test]
    fn attachments_dir_reads_from_env() {
        let mut vars = valid_legacy();
        vars.insert("ATTACHMENTS_DIR".to_string(), "/tmp/custom-dir".to_string());
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert_eq!(config.attachments.dir, PathBuf::from("/tmp/custom-dir"));
    }

    #[test]
    fn store_max_bytes_smaller_than_download_cap_is_conflict() {
        let mut vars = valid_legacy();
        vars.insert(
            "ATTACHMENT_MAX_DOWNLOAD_BYTES".to_string(),
            "1000".to_string(),
        );
        vars.insert("ATTACHMENT_STORE_MAX_BYTES".to_string(), "999".to_string());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));
    }

    #[test]
    fn store_max_bytes_equal_to_download_cap_is_accepted() {
        let mut vars = valid_legacy();
        vars.insert(
            "ATTACHMENT_MAX_DOWNLOAD_BYTES".to_string(),
            "1000".to_string(),
        );
        vars.insert("ATTACHMENT_STORE_MAX_BYTES".to_string(), "1000".to_string());
        Config::from_map(&vars, TransportKind::Stdio).expect("equal caps should be accepted");
    }

    #[test]
    fn zero_byte_caps_are_invalid() {
        for var in [
            "ATTACHMENT_MAX_DOWNLOAD_BYTES",
            "ATTACHMENT_STORE_MAX_BYTES",
        ] {
            let mut vars = valid_legacy();
            vars.insert(var.to_string(), "0".to_string());
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            assert!(matches!(err, ConfigError::Invalid { var: v, .. } if v == var));
        }
    }

    #[test]
    fn zero_minute_durations_are_invalid() {
        for var in ["CLEANUP_INTERVAL_MINUTES", "ATTACHMENT_EXPIRES_MINUTES"] {
            let mut vars = valid_legacy();
            vars.insert(var.to_string(), "0".to_string());
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            assert!(matches!(err, ConfigError::Invalid { var: v, .. } if v == var));
        }
    }

    #[test]
    fn auto_cleanup_enabled_parses_false() {
        let mut vars = valid_legacy();
        vars.insert("AUTO_CLEANUP_ENABLED".to_string(), "false".to_string());
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert!(!config.attachments.auto_cleanup_enabled);
    }

    #[test]
    fn upload_file_roots_parses_absolute_paths() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_MCP_UPLOAD_FILE_ROOTS".to_string(),
            "/srv/uploads, /data/uploads".to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert_eq!(
            config.attachments.upload_file_roots,
            vec![
                PathBuf::from("/srv/uploads"),
                PathBuf::from("/data/uploads")
            ]
        );
    }

    #[test]
    fn upload_file_roots_rejects_a_relative_path() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_MCP_UPLOAD_FILE_ROOTS".to_string(),
            "relative/path".to_string(),
        );
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_UPLOAD_FILE_ROOTS",
                ..
            }
        ));
    }

    #[test]
    fn expose_admin_tools_defaults_false_and_parses_true() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_MCP_EXPOSE_ADMIN_TOOLS".to_string(),
            "true".to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert!(config.attachments.expose_admin_tools);
    }

    #[test]
    fn public_url_rewrite_parses_a_valid_url() {
        let mut vars = valid_legacy();
        vars.insert(
            "REDMINE_PUBLIC_URL".to_string(),
            "https://public.example.com".to_string(),
        );
        let config = Config::from_map(&vars, TransportKind::Stdio).expect("should be valid");
        assert_eq!(
            config.attachments.public_url_rewrite.map(|u| u.to_string()),
            Some("https://public.example.com/".to_string())
        );
    }

    #[test]
    fn public_url_rewrite_with_userinfo_is_invalid() {
        // This URL is emitted to clients in rewritten content_urls, so
        // embedded credentials would leak.
        for url in [
            "https://user:pass@public.example.com",
            "https://user@public.example.com",
            "https://:pass@public.example.com",
            "https://@public.example.com",
        ] {
            let mut vars = valid_legacy();
            vars.insert("REDMINE_PUBLIC_URL".to_string(), url.to_string());
            let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "REDMINE_PUBLIC_URL",
                        ..
                    }
                ),
                "{url} must be rejected"
            );
        }
    }

    #[test]
    fn public_url_rewrite_rejects_non_http_scheme() {
        let mut vars = valid_legacy();
        vars.insert("REDMINE_PUBLIC_URL".to_string(), "ftp://x".to_string());
        let err = Config::from_map(&vars, TransportKind::Stdio).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_PUBLIC_URL",
                ..
            }
        ));
    }

    // --- public_base -------------------------------------------------------

    #[test]
    fn public_base_defaults_to_the_loopback_bind_when_no_public_host_is_set() {
        let cfg = http(&[]).expect("loopback default should be valid");
        assert_eq!(cfg.public_base.to_string(), "http://127.0.0.1:8000/");
    }

    #[test]
    fn public_base_uses_public_host_scheme_and_port() {
        let cfg = http(&[
            ("SERVER_HOST", "0.0.0.0"),
            ("PUBLIC_HOST", "mcp.example.com"),
            ("PUBLIC_PORT", "8443"),
            ("PUBLIC_SCHEME", "https"),
        ])
        .expect("should be valid");
        assert_eq!(cfg.public_base.to_string(), "https://mcp.example.com:8443/");
    }

    #[test]
    fn public_scheme_defaults_to_https_only_when_public_port_is_443() {
        let cfg = http(&[
            ("SERVER_HOST", "0.0.0.0"),
            ("PUBLIC_HOST", "mcp.example.com"),
            ("PUBLIC_PORT", "443"),
        ])
        .expect("should be valid");
        assert_eq!(cfg.public_base.scheme(), "https");

        let cfg = http(&[
            ("SERVER_HOST", "0.0.0.0"),
            ("PUBLIC_HOST", "mcp.example.com"),
            ("PUBLIC_PORT", "8080"),
        ])
        .expect("should be valid");
        assert_eq!(cfg.public_base.scheme(), "http");
    }

    #[test]
    fn public_scheme_rejects_unknown_values() {
        let err = http(&[("PUBLIC_SCHEME", "gopher")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "PUBLIC_SCHEME",
                ..
            }
        ));
    }

    #[test]
    fn a_non_loopback_bind_with_an_explicit_star_allowlist_but_no_public_host_still_fails_for_public_base()
     {
        // REDMINE_MCP_ALLOWED_HOSTS=* bypasses parse_allowed_hosts's own
        // PUBLIC_HOST requirement, but public_base still needs one.
        let err = http(&[
            ("SERVER_HOST", "0.0.0.0"),
            ("REDMINE_MCP_ALLOWED_HOSTS", "*"),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing {
                var: "PUBLIC_HOST",
                ..
            }
        ));
    }

    #[test]
    fn public_base_for_a_loopback_v6_bind_brackets_the_address() {
        let cfg = http(&[("SERVER_HOST", "::1")]).expect("loopback v6 should be valid");
        assert_eq!(cfg.public_base.to_string(), "http://[::1]:8000/");
    }

    // --- rate limiting (9.2) -----------------------------------------------

    #[test]
    fn rate_limit_defaults() {
        let cfg = http(&[]).expect("defaults should be valid");
        assert!(cfg.rate_limit.enabled);
        assert_eq!(cfg.rate_limit.standard_rps, 10);
        assert_eq!(cfg.rate_limit.standard_burst, 40);
        assert_eq!(cfg.rate_limit.strict_rps, 1);
        assert_eq!(cfg.rate_limit.strict_burst, 10);
        assert_eq!(cfg.rate_limit.max_keys, 10_000);
    }

    #[test]
    fn rate_limit_enabled_accepts_false() {
        let cfg =
            http(&[("REDMINE_MCP_RATE_LIMIT_ENABLED", "false")]).expect("false should be valid");
        assert!(!cfg.rate_limit.enabled);
    }

    #[test]
    fn rate_limit_enabled_rejects_a_non_boolean() {
        let err = http(&[("REDMINE_MCP_RATE_LIMIT_ENABLED", "sometimes")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_RATE_LIMIT_ENABLED",
                ..
            }
        ));
    }

    #[test]
    fn rate_limit_reads_each_var() {
        let cfg = http(&[
            ("REDMINE_MCP_RATE_LIMIT_RPS", "5"),
            ("REDMINE_MCP_RATE_LIMIT_BURST", "20"),
            ("REDMINE_MCP_RATE_LIMIT_AUTH_RPS", "2"),
            ("REDMINE_MCP_RATE_LIMIT_AUTH_BURST", "3"),
            ("REDMINE_MCP_RATE_LIMIT_MAX_KEYS", "500"),
        ])
        .expect("should be valid");
        assert_eq!(cfg.rate_limit.standard_rps, 5);
        assert_eq!(cfg.rate_limit.standard_burst, 20);
        assert_eq!(cfg.rate_limit.strict_rps, 2);
        assert_eq!(cfg.rate_limit.strict_burst, 3);
        assert_eq!(cfg.rate_limit.max_keys, 500);
    }

    #[test]
    fn rate_limit_rps_zero_is_invalid() {
        let err = http(&[("REDMINE_MCP_RATE_LIMIT_RPS", "0")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_RATE_LIMIT_RPS",
                ..
            }
        ));
    }

    #[test]
    fn rate_limit_auth_rps_non_numeric_is_invalid() {
        let err = http(&[("REDMINE_MCP_RATE_LIMIT_AUTH_RPS", "fast")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_RATE_LIMIT_AUTH_RPS",
                ..
            }
        ));
    }

    #[test]
    fn rate_limit_max_keys_zero_is_invalid() {
        let err = http(&[("REDMINE_MCP_RATE_LIMIT_MAX_KEYS", "0")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_RATE_LIMIT_MAX_KEYS",
                ..
            }
        ));
    }

    #[test]
    fn rate_limit_burst_below_rps_is_invalid() {
        let err = http(&[
            ("REDMINE_MCP_RATE_LIMIT_RPS", "10"),
            ("REDMINE_MCP_RATE_LIMIT_BURST", "5"),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_RATE_LIMIT_BURST",
                ..
            }
        ));
    }

    #[test]
    fn rate_limit_auth_burst_below_auth_rps_is_invalid() {
        let err = http(&[
            ("REDMINE_MCP_RATE_LIMIT_AUTH_RPS", "5"),
            ("REDMINE_MCP_RATE_LIMIT_AUTH_BURST", "1"),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "REDMINE_MCP_RATE_LIMIT_AUTH_BURST",
                ..
            }
        ));
    }

    #[test]
    fn rate_limit_burst_equal_to_rps_is_valid() {
        let cfg = http(&[
            ("REDMINE_MCP_RATE_LIMIT_RPS", "10"),
            ("REDMINE_MCP_RATE_LIMIT_BURST", "10"),
        ])
        .expect("burst == rps should be valid");
        assert_eq!(cfg.rate_limit.standard_burst, 10);
    }
}
