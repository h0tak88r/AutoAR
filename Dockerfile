# syntax=docker/dockerfile:1
# --- Builder stage: install Go-based security tools and build AutoAR bot ---
FROM golang:1.26-bookworm AS builder

WORKDIR /app

# Install system packages required for building tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl build-essential cmake libpcap-dev ca-certificates \
    pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Install external tools used by AutoAR that are called as subprocess binaries.
# NOTE: httpx and nuclei are used as Go packages (go.mod), no binary needed.
# NOTE: interlace was removed — replaced by native Go concurrency.
# TruffleHog is called as a CLI binary by githubscan.go, so it must be installed here.
# Pinned to release tags (not HEAD / @latest) so a compromised or broken upstream
# commit can't silently land in the image. Bump deliberately.
ARG TRUFFLEHOG_VERSION=v3.98.1
ARG PUREDNS_VERSION=v2.1.1
# massdns: puredns only drives it. Without the binary every puredns run exits 1
# and ASR's DNS brute force found nothing.
ARG MASSDNS_VERSION=v1.1.0
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    git clone --depth 1 --branch ${TRUFFLEHOG_VERSION} https://github.com/trufflesecurity/trufflehog.git /tmp/trufflehog && \
    cd /tmp/trufflehog && \
    go build -o /go/bin/trufflehog . && \
    cd /app && \
    rm -rf /tmp/trufflehog && \
    go install -v github.com/d3mondev/puredns/v2@${PUREDNS_VERSION} && \
    git clone --depth 1 --branch ${MASSDNS_VERSION} https://github.com/blechschmidt/massdns.git /tmp/massdns && \
    make -C /tmp/massdns && \
    cp /tmp/massdns/bin/massdns /go/bin/massdns && \
    rm -rf /tmp/massdns

# Build AutoAR main CLI and entrypoint
WORKDIR /app

# Copy go.mod and go.sum first
COPY go.mod go.sum ./

# Download dependencies (module graph only) — cached between builds
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

# Copy application source
COPY cmd/ ./cmd/
COPY internal/ ./internal/

# Build main autoar binary from cmd/autoar (CGO enabled for naabu/libpcap).
# BuildKit cache mounts keep the Go build cache and module cache between
# builds, so a source-only change rebuilds in ~30s instead of ~5 min.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=1 GOOS=linux go build -mod=readonly -ldflags="-s -w" -o /app/autoar ./cmd/autoar

# Build entrypoint binary (replaces docker-entrypoint.sh)
WORKDIR /app/internal/scanner/entrypoint
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=1 GOOS=linux go build -mod=readonly -ldflags="-s -w" -o /app/autoar-entrypoint .
WORKDIR /app

# --- Runtime stage: minimal Debian image ---
FROM debian:bookworm-slim

# NOTE: AUTOAR_CONFIG_FILE is gone — autoar.yaml was never parsed (internal/config's
# GetConfigValue was a TODO stub that returned the default), so the variable and
# the autoar.sample.yaml this stage used to COPY were both inert.
ENV AUTOAR_SCRIPT_PATH=/usr/local/bin/autoar \
    AUTOAR_RESULTS_DIR=/app/new-results

WORKDIR /app

# System deps for runtime and common tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl ca-certificates tini jq dnsutils libpcap0.8 \
    docker.io \
    python3 sqlmap nmap \
    unzip zip \
    && rm -rf /var/lib/apt/lists/*

# PostgreSQL 18 client tools (pg_dump / pg_restore) from the PGDG repository.
# Debian bookworm ships client 15, and pg_dump refuses to dump a server NEWER
# than itself, so the stock package cannot back up the Postgres 18 database
# production runs on (see internal/dbbackup). A newer client dumps older
# servers fine, so 18 also covers the postgres:16 "localdb" compose profile.
# internal/dbbackup/dockerfile_test.go fails CI if this drifts below the server.
RUN install -d /usr/share/postgresql-common/pgdg \
    && curl -fsSL -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc https://www.postgresql.org/media/keys/ACCC4CF8.asc \
    && echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main" > /etc/apt/sources.list.d/pgdg.list \
    && apt-get update && apt-get install -y --no-install-recommends postgresql-client-18 \
    && rm -rf /var/lib/apt/lists/*

# Claude Code CLI: the admin-only AI provider that runs on the operator's own
# Claude plan (internal/brain/claudecode.go). The native installer writes to
# root's home, so the binary is copied onto PATH for the autoar user and the
# installer's files are removed. The version is fixed because the hunt engine's
# planning depends on its flags and prompt cache: before raising it, run
# TestLivePromptCache (internal/huntllm) with the new one. Auto-updates are off
# at runtime.
ARG CLAUDE_CODE_VERSION=2.1.354
RUN curl -fsSL https://claude.ai/install.sh | bash -s ${CLAUDE_CODE_VERSION} \
    && install -m 0755 "$(readlink -f /root/.local/bin/claude)" /usr/local/bin/claude \
    && /usr/local/bin/claude --version \
    && rm -rf /root/.local/bin/claude /root/.local/share/claude /root/.claude /root/.claude.json

# Copy only public runtime assets. Optional AI-agent guides can be mounted at
# /app/skills; the public image deliberately has no private operator playbooks.
COPY regexes/ ./regexes/
COPY templates/ ./templates/
COPY web/static/data/ ./web/static/data/
COPY env.example ./

# Clone submodules directly. nuclei-templates is ProjectDiscovery's public
# library: nuclei_target's full/cves/panels/default-logins/vulnerabilities modes
# read it from /app/nuclei-templates, and without it they silently ran only the
# custom templates above. Its .git is dropped to keep the image small; each
# release ships the library as of its build.
RUN cd /app && \
    rm -rf nuclei_templates Wordlists nuclei-templates && \
    git clone --depth 1 https://github.com/h0tak88r/nuclei_templates.git nuclei_templates && \
    git clone --depth 1 https://github.com/h0tak88r/Wordlists.git Wordlists && \
    git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git nuclei-templates && \
    rm -rf nuclei-templates/.git

# Copy Go tools from builder stage
COPY --from=builder /go/bin/ /usr/local/bin/
# Copy main autoar binary
COPY --from=builder /app/autoar /usr/local/bin/autoar
# Copy entrypoint binary
COPY --from=builder /app/autoar-entrypoint /usr/local/bin/autoar-entrypoint
# Create main.sh symlink to autoar for backward compatibility
RUN ln -sf /usr/local/bin/autoar /app/main.sh && \
    chmod +x /usr/local/bin/autoar 2>/dev/null || true

# Ensure directories exist. /app/skills is intentionally empty unless optional
# public or user-provided AI-agent guides are mounted there.
RUN mkdir -p /app/new-results /app/nuclei_templates /app/skills || true

# Permissions
RUN chmod +x /usr/local/bin/autoar-entrypoint \
    && echo "All modules are now Go-based - pure Go implementation" || true

# Add a non-root user.
# `ulimit -n 1024` first: some libc/useradd versions loop over every possible file
# descriptor up to the (build container's) nofile limit, which can busy-spin for
# minutes when that limit is huge. Capping it keeps this step fast.
RUN ulimit -n 1024 2>/dev/null || true; \
    useradd -m -u 10001 autoar && \
    chown -R autoar:autoar /app && \
    chown autoar:autoar /usr/local/bin/autoar-entrypoint
USER autoar

EXPOSE 8000

# Use tini as init for proper signal handling
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/autoar-entrypoint"]

# Basic healthcheck: verify the API server responds, not just that the process exists (#18)
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD curl -sf http://localhost:${API_PORT:-8000}/health || exit 1
