# syntax=docker/dockerfile:1
#
# Multi-stage, openSUSE bases throughout. Released as a multi-arch
# (amd64/arm64) image at ghcr.io/geckonia/ruprogress-mcp by
# .github/workflows/release.yml; for a local build pin a single arch
# on the command line, e.g.:
#   docker build --platform linux/arm64 -t ruprogress-mcp:dev .
#
# Builder is Tumbleweed with the distro cargo/rust; runtime is BCI
# micro, the smallest openSUSE tier that fits (glibc + CA bundle,
# no package manager) — less exploit surface than
# a full Tumbleweed runtime, and the binary's glibc matches the
# builder's. Both bases are pinned by tag and index digest;
# Dependabot bumps the digests weekly (registry.opensuse.org
# garbage-collects superseded digests, so stale pins rot) and
# .github/workflows/docker.yml smoke-tests every bump.

FROM registry.opensuse.org/opensuse/tumbleweed:latest@sha256:7086bb4ab6d0db09acf9daf087fad1d866d85d91cf787a92de111d7ccd4d7e23 AS builder
RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --no-recommends cargo rust gcc \
    && zypper clean --all
WORKDIR /build
COPY . .
RUN cargo build --locked --release --bin ruprogress-mcp
RUN mkdir -p /build/attachments-seed && chmod 700 /build/attachments-seed

FROM registry.opensuse.org/opensuse/bci/bci-micro:latest@sha256:5d3deba924649d7c81ec3c9678f26e7e3aa5d82260fb1d2db55e8261e1ae0902
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/geckonia/ruprogress-mcp" \
      org.opencontainers.image.description="MCP server exposing Redmine's REST API to MCP clients over stdio and streamable HTTP" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"

# BCI micro ships glibc but not libgcc_s, which the binary links.
COPY --from=builder /usr/lib64/libgcc_s.so.1 /usr/lib64/libgcc_s.so.1
COPY --from=builder /build/target/release/ruprogress-mcp /usr/local/bin/ruprogress-mcp
# uid/gid 65532, the conventional nonroot id; numeric so no passwd
# entry is needed in the micro base.
COPY --from=builder --chown=65532:65532 /build/attachments-seed /var/lib/ruprogress-mcp/attachments
USER 65532:65532

# A container's network namespace is the isolation loopback binding relies on
# on a bare host; SERVER_HOST=0.0.0.0 alone is a startup error until
# PUBLIC_HOST (or REDMINE_MCP_ALLOWED_HOSTS) is also set — see
# docs/configuration.md#exposing-the-server-on-a-network.
ENV SERVER_HOST=0.0.0.0
ENV ATTACHMENTS_DIR=/var/lib/ruprogress-mcp/attachments
VOLUME ["/var/lib/ruprogress-mcp/attachments"]

EXPOSE 8000

# /livez only — never /readyz, which depends on Redmine and would turn a
# Redmine outage into a restart loop. Orchestrator readiness probes should
# point at /readyz separately (see docker-compose.yml).
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/ruprogress-mcp", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/ruprogress-mcp"]
CMD ["--transport", "http"]
