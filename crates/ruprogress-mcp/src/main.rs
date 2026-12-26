//! CLI entry point: parse args, resolve config, run the MCP server over the
//! selected transport. stdout is reserved for the JSON-RPC stream once the
//! stdio server starts — everything else (tracing, `--print-config`) goes to
//! stderr/a raw stdout write that bypasses the `print_stdout` lint
//! deliberately (see `print_config` below).

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use clap::Parser;
use redmine_client::{RedmineClient, RedmineClientBuilder};
use ruprogress_mcp::attachments::{self, AttachmentStore};
use ruprogress_mcp::config::{AuthMode, Config, TransportKind};
use ruprogress_mcp::server::RedmineMcp;
use ruprogress_mcp::transport;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// How long in-flight HTTP requests get to finish after a shutdown signal.
const HTTP_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Parser, Debug)]
#[command(name = "ruprogress-mcp")]
struct Cli {
    #[arg(long, value_enum, default_value_t = CliTransport::Stdio)]
    transport: CliTransport,
    #[arg(long)]
    env_file: Option<PathBuf>,
    #[arg(long)]
    log_level: Option<String>,
    /// Print the redacted resolved config and exit.
    #[arg(long)]
    print_config: bool,
    /// GET `/livez` on the local `SERVER_PORT` and exit 0/1. The container
    /// `HEALTHCHECK`: distroless has no shell and no `curl`, so the binary
    /// has to check itself.
    #[arg(long)]
    healthcheck: bool,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum CliTransport {
    Stdio,
    Http,
}

impl From<CliTransport> for TransportKind {
    fn from(kind: CliTransport) -> Self {
        match kind {
            CliTransport::Stdio => Self::Stdio,
            CliTransport::Http => Self::Http,
        }
    }
}

/// One log-filter source (`--log-level` or `RUST_LOG`), validated:
/// `Some(spec)` only when the value carries at least one directive
/// `EnvFilter` accepts. An empty/blank value, a separator-only value
/// (`,` — what a templated join of two empty directive variables
/// produces), and a value with an invalid directive are each warned
/// about by name and treated as unset: installed as-is, the first
/// two are an `EnvFilter` with no global level and the third is
/// dropped directive-by-directive, all silently suppressing the
/// startup `WARN`s this server emits — the exact failure the
/// recognised-name warnings exist to prevent. A target-only spec
/// (`rmcp=info`) is a valid directive and is honoured as written.
fn usable_log_filter(
    name: &str,
    value: Option<&str>,
    warnings: &mut Vec<String>,
) -> Option<String> {
    let value = value?;
    if value.trim().is_empty() {
        warnings.push(format!("{name} is set but empty; it is treated as unset"));
        None
    } else if value
        .split(',')
        .all(|directive| directive.trim().is_empty())
    {
        warnings.push(format!(
            "{name} contains no log directives; it is treated as unset"
        ));
        None
    } else if tracing_subscriber::EnvFilter::try_new(value).is_err() {
        warnings.push(format!(
            "{name} is not a valid log filter; it is treated as unset"
        ));
        None
    } else {
        Some(value.to_string())
    }
}

/// Resolve the tracing filter from `--log-level`, falling back to
/// `RUST_LOG`, defaulting to `info`. Both sources are validated (see
/// [`usable_log_filter`]) even when `--log-level` wins, so an empty
/// or invalid `RUST_LOG` is still named rather than silently
/// shadowed. Returns the filter spec and the warnings to emit once
/// tracing is up.
fn resolve_log_filter(log_level: Option<&str>, rust_log: Option<&str>) -> (String, Vec<String>) {
    let mut warnings = Vec::new();
    let cli = usable_log_filter("--log-level", log_level, &mut warnings);
    let env = usable_log_filter("RUST_LOG", rust_log, &mut warnings);
    (cli.or(env).unwrap_or_else(|| "info".to_string()), warnings)
}

/// `vars` is the merged env-file/process-environment map (the same
/// one `Config::from_map` consumes), so `RUST_LOG` and
/// `REDMINE_MCP_LOG_FORMAT` set in an env file take effect too.
/// Tracing must be installed before `Config::from_map` runs so its
/// own startup warnings land under the installed subscriber — see
/// `Config::log_format`'s doc comment.
fn init_tracing(log_level: Option<&str>, vars: &BTreeMap<String, String>) {
    use ruprogress_mcp::policy::log_format::LogFormat;

    let format = vars
        .get("REDMINE_MCP_LOG_FORMAT")
        .and_then(|value| LogFormat::parse(value))
        .unwrap_or_default();
    let (requested, empty_warnings) =
        resolve_log_filter(log_level, vars.get("RUST_LOG").map(String::as_str));
    let (filter, overridden_floors) = ruprogress_mcp::logging::env_filter(&requested);
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false);
    match format {
        LogFormat::Json => builder.json().init(),
        LogFormat::Text => builder.init(),
    }
    for warning in empty_warnings {
        tracing::warn!("{warning}");
    }
    for target in overridden_floors {
        tracing::warn!(
            "RUST_LOG enables `{target}` above the payload-safety floor; request and response \
             bodies may be written to the log"
        );
    }
}

/// Load `.env`-style entries without ever mutating the process environment
/// (`dotenvy::dotenv()` would; edition 2024 makes `std::env::set_var`
/// `unsafe`, which this workspace forbids — see ADR 0002). Real environment
/// variables take precedence over the file.
fn load_env_map(env_file: Option<&Path>) -> anyhow::Result<BTreeMap<String, String>> {
    let file_entries = match env_file {
        Some(path) => {
            let iter = dotenvy::from_path_iter(path)
                .with_context(|| format!("failed to open --env-file {}", path.display()))?;
            iter.collect::<Result<Vec<_>, _>>()
                .with_context(|| format!("failed to parse --env-file {}", path.display()))?
        }
        None => dotenvy::dotenv_iter().map_or_else(
            |_| Ok(Vec::new()),
            |iter| {
                iter.collect::<Result<Vec<_>, _>>()
                    .context("failed to parse .env")
            },
        )?,
    };
    let mut vars: BTreeMap<String, String> = file_entries.into_iter().collect();
    vars.extend(std::env::vars());
    Ok(vars)
}

/// Bypasses `print!`/`println!` (denied by `clippy::print_stdout`) with a raw
/// stdout write: intentional, since the server has not started yet and this
/// is the one place a human-facing message belongs on stdout.
fn print_config(config: &Config) -> anyhow::Result<()> {
    let summary = serde_json::to_string_pretty(&config.redacted_summary())?;
    let mut stdout = std::io::stdout();
    stdout.write_all(summary.as_bytes())?;
    stdout.write_all(b"\n")?;
    Ok(())
}

/// How long `--healthcheck`'s GET is allowed to take before it counts as a
/// failure. Deliberately short: a container orchestrator's own healthcheck
/// timeout wraps this, and a hung probe should not be the reason a restart
/// is late.
const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(2);

/// `--healthcheck`'s fallback when `SERVER_PORT` is unset, matching
/// `config::DEFAULT_SERVER_PORT` (private to that module, so restated here
/// rather than exported just for this).
const HEALTHCHECK_DEFAULT_PORT: u16 = 8000;

/// Runs before config resolution: no Redmine credential, no attachments
/// directory, nothing this probe needs beyond the port the server itself
/// bound to. Returns whether `/livez` answered with a success status.
async fn healthcheck() -> bool {
    let port = std::env::var("SERVER_PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(HEALTHCHECK_DEFAULT_PORT);
    let url = format!("http://127.0.0.1:{port}/livez");
    let Ok(client) = reqwest::Client::builder()
        .timeout(HEALTHCHECK_TIMEOUT)
        .build()
    else {
        return false;
    };
    matches!(client.get(&url).send().await, Ok(response) if response.status().is_success())
}

/// If `AUTO_CLEANUP_ENABLED`, spawns the background sweeper and returns the
/// tracker plus the token that stops it; `None` otherwise, in which case
/// there is nothing to join on shutdown.
fn maybe_spawn_sweeper(
    config: &Config,
    store: &Arc<AttachmentStore>,
) -> Option<(TaskTracker, CancellationToken)> {
    if !config.attachments.auto_cleanup_enabled {
        return None;
    }
    let ct = CancellationToken::new();
    let tracker = attachments::spawn_sweeper(
        Arc::clone(store),
        config.attachments.cleanup_interval,
        ct.clone(),
    );
    Some((tracker, ct))
}

/// Cancels and joins the sweeper task, if one was spawned. Bounded by the
/// same drain timeout as the HTTP transport: the sweeper does nothing that
/// should ever take long, so a hang here is a bug, not something to wait out.
async fn stop_sweeper(sweeper: Option<(TaskTracker, CancellationToken)>) {
    let Some((tracker, ct)) = sweeper else {
        return;
    };
    ct.cancel();
    if tokio::time::timeout(HTTP_DRAIN_TIMEOUT, tracker.wait())
        .await
        .is_err()
    {
        tracing::warn!("attachment sweeper task did not exit before the drain timeout");
    }
}

/// Only `AuthMode::Legacy` attaches an ambient credential here: every other
/// mode's credential arrives per request (`legacy-per-user`'s header,
/// `oauth`/`oauth-proxy`'s bearer token), so the client this server owns
/// must stay anonymous or every request would silently ride on whichever
/// credential happened to be built in.
fn build_redmine_client(config: &Config) -> anyhow::Result<RedmineClient> {
    let mut builder = config
        .redmine
        .apply_tls_options(RedmineClientBuilder::new(config.redmine.url.clone()))?;
    if let AuthMode::Legacy { credential } = &config.auth {
        builder = builder.credential(credential.clone());
    }
    builder
        .build()
        .context("failed to build the Redmine client")
}

/// Waits for `SIGTERM`/`SIGINT`. Raced against the whole serve-and-wait
/// sequence in `main` (not just after it), because `RunningService::serve`
/// blocks until a client sends `initialize` — a signal handler installed
/// only after `.await`ing `serve()` would never see a signal that arrives
/// before a client connects, and the process would die to the *default*
/// signal disposition (uncaught, no graceful exit) instead.
async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// stdio shutdown: abort the serving task. See `transport::stdio` for why a
/// graceful drain is not attainable — and not needed — there.
async fn run_stdio(server: RedmineMcp) -> anyhow::Result<()> {
    // Race a *spawned* task against the signal, not the future directly:
    // `serve()` reads from stdin on a blocking OS thread, which the same
    // SIGTERM can also interrupt (EINTR), nondeterministically finishing
    // that branch with a spurious transport error instead of letting the
    // signal branch win outright. Aborting the task on shutdown sidesteps
    // that race entirely.
    let mut handle = tokio::spawn(transport::stdio::serve(server));
    tokio::select! {
        result = &mut handle => match result {
            Ok(inner) => inner?,
            Err(join_err) if join_err.is_cancelled() => {}
            Err(join_err) => return Err(join_err.into()),
        },
        () = wait_for_shutdown_signal() => {
            tracing::info!("shutdown signal received, exiting");
            handle.abort();
            // `tokio::io::stdin()` (used by `transport::stdio::serve`) reads
            // on an uncancellable blocking OS thread by its own documented
            // design. If the client hasn't closed stdin, that thread is
            // still parked in a blocking read and the runtime's `Drop`
            // would hang forever waiting to join it. Exit immediately
            // instead of falling through to that shutdown path.
            std::process::exit(0);
        }
    }
    Ok(())
}

/// HTTP shutdown: cancel, then drain. The token is shared with both
/// `axum::serve`'s graceful shutdown and rmcp's own service config, so a
/// signal stops accepting connections and terminates in-flight MCP work from
/// the same edge.
async fn run_http(
    server: RedmineMcp,
    cfg: &ruprogress_mcp::config::HttpConfig,
) -> anyhow::Result<()> {
    let ct = CancellationToken::new();
    let mut handle = tokio::spawn({
        let (server, cfg, ct) = (server, cfg.clone(), ct.clone());
        async move { transport::http::serve(server, &cfg, ct).await }
    });

    tokio::select! {
        result = &mut handle => return result?,
        () = wait_for_shutdown_signal() => {
            tracing::info!("shutdown signal received, draining in-flight requests");
            ct.cancel();
        }
    }

    if let Ok(joined) = tokio::time::timeout(HTTP_DRAIN_TIMEOUT, handle).await {
        joined??;
        tracing::info!("drained cleanly");
    } else {
        tracing::warn!(
            timeout_secs = HTTP_DRAIN_TIMEOUT.as_secs(),
            "in-flight requests did not finish before the drain timeout; exiting anyway"
        );
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if cli.healthcheck {
        std::process::exit(i32::from(!healthcheck().await));
    }
    let vars = load_env_map(cli.env_file.as_deref())?;
    init_tracing(cli.log_level.as_deref(), &vars);
    let config = Config::from_map(&vars, TransportKind::from(cli.transport))?;

    if cli.print_config {
        return print_config(&config);
    }
    if let Some(advisory) = config.redmine_version_advisory() {
        tracing::warn!("{advisory}");
    }

    let http = config.transport.as_http().cloned();
    let client = build_redmine_client(&config)?;
    let attachments = Arc::new(
        AttachmentStore::init(&config.attachments)
            .context("failed to initialize the attachment store")?,
    );
    let sweeper = maybe_spawn_sweeper(&config, &attachments);
    let server = RedmineMcp::new(client, config, attachments);

    let result = match &http {
        Some(cfg) => run_http(server, cfg).await,
        None => run_stdio(server).await,
    };
    stop_sweeper(sweeper).await;
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::resolve_log_filter;

    #[test]
    fn empty_or_blank_log_filter_is_treated_as_unset_and_named() {
        for blank in ["", "  "] {
            let (filter, warnings) = resolve_log_filter(None, Some(blank));
            assert_eq!(filter, "info", "{blank:?}");
            assert_eq!(warnings.len(), 1, "{blank:?}: {warnings:?}");
            assert!(
                warnings
                    .join(
                        "
"
                    )
                    .contains("RUST_LOG"),
                "{warnings:?}"
            );

            let (filter, warnings) = resolve_log_filter(Some(blank), Some("debug"));
            assert_eq!(filter, "debug", "{blank:?}");
            assert!(
                warnings
                    .join(
                        "
"
                    )
                    .contains("--log-level"),
                "{warnings:?}"
            );

            let (filter, warnings) = resolve_log_filter(Some(blank), Some(blank));
            assert_eq!(filter, "info", "{blank:?}");
            assert_eq!(warnings.len(), 2, "{blank:?}: {warnings:?}");
        }
        let (filter, warnings) = resolve_log_filter(Some("warn"), Some("debug"));
        assert_eq!(filter, "warn");
        assert_eq!(warnings, Vec::<String>::new());
        let (filter, warnings) = resolve_log_filter(None, None);
        assert_eq!(filter, "info");
        assert_eq!(warnings, Vec::<String>::new());
    }

    #[test]
    fn separator_only_or_invalid_log_filter_is_treated_as_unset_and_named() {
        // Separator-only: no directives at all.
        for spec in [",", " , ", ",,"] {
            let (filter, warnings) = resolve_log_filter(None, Some(spec));
            assert_eq!(filter, "info", "{spec:?}");
            assert_eq!(warnings.len(), 1, "{spec:?}: {warnings:?}");
            assert!(warnings[0].contains("RUST_LOG"), "{warnings:?}");
            assert!(warnings[0].contains("no log directives"), "{warnings:?}");

            let (filter, warnings) = resolve_log_filter(Some(spec), Some("debug"));
            assert_eq!(filter, "debug", "{spec:?}");
            assert!(warnings[0].contains("--log-level"), "{warnings:?}");
        }
        // Invalid directive anywhere in the spec: the whole value is
        // treated as unset, not installed minus the bad directive.
        for spec in ["foo=bar", "debug,foo=bar", "==", "=info"] {
            let (filter, warnings) = resolve_log_filter(None, Some(spec));
            assert_eq!(filter, "info", "{spec:?}");
            assert_eq!(warnings.len(), 1, "{spec:?}: {warnings:?}");
            assert!(warnings[0].contains("RUST_LOG"), "{warnings:?}");
            assert!(
                warnings[0].contains("not a valid log filter"),
                "{warnings:?}"
            );
        }
        // Valid shapes stay honoured as written, including a
        // trailing separator and a target-only directive.
        for spec in ["info,", ",info", "rmcp=info", "off"] {
            let (filter, warnings) = resolve_log_filter(None, Some(spec));
            assert_eq!(filter, spec, "{spec:?}");
            assert_eq!(warnings, Vec::<String>::new(), "{spec:?}");
        }
    }

    #[test]
    fn shadowed_empty_or_invalid_rust_log_is_still_named() {
        // A valid --log-level wins, but an empty/invalid RUST_LOG is
        // still warned about by name instead of silently shadowed.
        for (rust_log, needle) in [
            ("", "RUST_LOG is set but empty"),
            ("  ", "RUST_LOG is set but empty"),
            (",", "RUST_LOG contains no log directives"),
            ("foo=bar", "RUST_LOG is not a valid log filter"),
        ] {
            let (filter, warnings) = resolve_log_filter(Some("info"), Some(rust_log));
            assert_eq!(filter, "info", "{rust_log:?}");
            assert_eq!(warnings.len(), 1, "{rust_log:?}: {warnings:?}");
            assert!(warnings[0].contains(needle), "{warnings:?}");
        }
    }
}
