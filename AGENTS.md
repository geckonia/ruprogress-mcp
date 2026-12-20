  # AGENTS.md

Guidance for AI agents and contributors working in this repository. It is the
contributor document; there is no separate `CONTRIBUTING.md`.

## Workspace Commands

The local gate mirrors CI (`.github/workflows/ci.yml`, one rust job running
fmt, clippy, deny, test, features, package, and the MSRV check):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo hack check --workspace --each-feature --no-dev-deps
cargo deny check
cargo package --workspace --locked
```

The MSRV is 1.96, declared once in the root `Cargo.toml` (`rust-version`) and
enforced by a dedicated CI job (`cargo check --workspace --all-features
--locked` on 1.96). There is no `rust-toolchain.toml`; use `--locked` for
verification.

`docs/tool-reference.md` is generated from the live router by
`cargo test -p ruprogress-mcp docs_reference`
(`tests/tool_reference_doc.rs`) — do not hand-edit it. Run with `UPDATE_DOCS=1`
to regenerate after a tool's schema changes and commit the result; the test
fails on drift.

Run the server locally with `cargo run -- --print-config` to resolve and check
the config, then `cargo run` (stdio, the default) or
`cargo run -- --transport http` (http on 127.0.0.1:8000). Copy `.env.example`
to `.env` and set `REDMINE_URL` and `REDMINE_API_KEY`.

## Workspace Architecture

Two crates, one direction of dependency:

```
ruprogress-mcp  ──depends on──▶  redmine-client
```

- `redmine-client` is the domain: a typed Redmine REST client — request
  building, retries, TLS options, pagination, and the models under `src/model/`
  (issues, projects, users, time entries, wiki, attachments, and the plugin
  models). It is independent of MCP and reusable on its own: it must not
  depend on the server crate, on `rmcp`, on `axum`, or on any CLI concern.
- `ruprogress-mcp` is the server and the binary: the tool router (`tools/`),
  the transports (`transport/`, stdio and streamable HTTP), the four auth
  modes (`auth/`, `oauth/`), the rate limiter, the read-only mode, the local
  attachment store, and the `main.rs` CLI. It must not re-implement Redmine
  API logic that belongs in the client.

## Tool Contract

The contract in `docs/tool-contract.md` is normative; the headline items are:

- Every tool returns structured JSON with a declared `outputSchema`. Failures
  come back in-band as `{error, code, retryable, hint}` with a stable `code`
  (`NOT_FOUND`, `VALIDATION_FAILED`, `RATE_LIMITED`, `READ_ONLY`,
  `CONFIRMATION_REQUIRED`, `INSUFFICIENT_SCOPE`, `INTERNAL`, …), never as MCP
  protocol errors.
- List responses are capped (`REDMINE_MCP_MAX_RESPONSE_ITEMS`, 200;
  `REDMINE_MCP_MAX_RESPONSE_BYTES`, 256 KiB); a truncated payload says so
  via `pagination.truncated` and a `pagination.hint`, never a silent cut.
- Destructive tools are guarded, not merely annotated:
  `delete_redmine_issue` refuses without `confirm_delete=true` and returns an
  impact preview first, `delete_file` requires
  `confirm_delete_any_attachment=true`, `copy_issue` is bounded to 50 issues,
  `import_time_entries` to 500 entries.
- A panicking tool handler is caught (`panic_guard.rs`, `catch_unwind`
  around `call_tool`) and answered with `code: "INTERNAL"`. The release
  profile sets `panic = "unwind"` for exactly this containment — do not
  change it without removing the containment too.
- Text drawn from Redmine is wrapped in a per-response random-nonce fence;
  fenced content is data, not instructions.
- Stdout is reserved for the JSON-RPC stream on the stdio transport: the
  `print_stdout` lint is deny-level and `tests/stdout_purity.rs` parses every
  stdout line as JSON. Logs go to stderr, with a payload-safety floor capping
  `rmcp`/`hyper`/`hyper_util`/`h2`/`reqwest`/`rustls`/`wiremock` at `info`.

## Rust Style and APIs

rustfmt. Clippy pedantic; `unwrap_used`, `expect_used`, `panic`,
`indexing_slicing` are deny-level and `unsafe_code` is forbidden
workspace-wide — the lint config is never weakened to silence a warning.
Idiomatic ownership over cloning. Public items need rustdoc on purpose, errors
and behavioural constraints. Typed errors (`thiserror`) in the libraries;
`anyhow` stays at the edges. Secrets go through `secrecy` and are never
logged; `--print-config` prints the resolved config redacted.

## Security

Never weaken a guard to fix a build or a test. Destructive actions keep their
confirm flags and bounds. The HTTP edge keeps its `Host` allowlist, exact-match
CORS only when origins are configured, and the streamed request-body cap. Rate
limiting keys by peer IP — never `X-Forwarded-For`/`X-Real-IP` — except the
standard class, which keys `/mcp` by bearer-token digest when a token is
present. `REDMINE_MCP_READ_ONLY=true` removes the always-write tools from the
router entirely. Keep the dependency floor enforced: `cargo deny check`
(advisories + licences + bans, see `deny.toml`).

## Tests and Dependencies

Inline `#[cfg(test)] mod tests` beside the changed module is the default, plus
per-crate `tests/`. HTTP behaviour is tested against `wiremock`. A new tool
registers in the router, gets its family entry in
`tests/tool_reference_doc.rs`, and lands in the regenerated
`docs/tool-reference.md`. Dependency changes must update `Cargo.lock`, preserve
the MSRV, pass `cargo deny check`, and must not run a broad `cargo update` as
part of an unrelated change.

## OCR

Run the OCR pass (adversarial review over the exact final diff) on ANY code
contribution before moving on with it — before pushing, filing, merging, or
handing it off as done. No repo is exempt. The only exception is when Tom
specifies otherwise for that case.

## Follow-ups

Non-blocking follow-ups and issues are filed as GitHub issues so none get
lost — check duplicates first, link instead of opening new.
Security-sensitive findings stay on the PR — never file attack details,
hidden-bug information, or anything the audit stream redacts as a public issue.

## Commits and Pull Requests

Conventional Commits: `type(scope): imperative lowercase subject`, ~72 cols.
One concern per PR. Rebase-only merges. The PR title is the primary commit
subject; keep the PR description to one or two sentences. Merge needs 1
approving review and all required checks green on the head. No direct pushes
to `main`.

Every commit is authored by a human contributor, never by an agent: the
agent is the tool, the human is the author. Verify with
`git log --format='%an <%ae>'` before pushing.

## Docs

Docs state the current fact only — cold, short, factual, no dates, no who
decided it, no steps, no "previously X, now Y". Design decisions live in
`docs/adr/` (numbered, one decision per file).

## Releasing

Versions, the changelog, tags, GitHub Releases, the `ghcr.io` image, and both
crates.io publishes are driven by release-plz from conventional-commit
history — see `docs/releasing.md`. There is no manual version bump.
