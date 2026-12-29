# syntax=docker/dockerfile:1
#
# AutoAR's hunt engine (ghcr.io/h0tak88r/autoar-hunt), built from source with this
# directory as the context: docker build -t autoar-hunt:dev artex/
#
#   web app (web) -> Go binary with the embedded web app (build) -> runtime image
#
# The runtime holds only what an authorized web hunt needs. Password crackers,
# login brute-forcers and LAN tools are left out on purpose; do not add them.

# ---------------------------------------------------------------- frontend ---
# Pinned to the Node 22 line the CI/release workflows use. On the build platform
# only; the frontend static export is architecture-independent.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS web
ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
# Cache mounts keep npm, Next.js and Go caches between builds, so an update
# recompiles only what changed. They are not part of the image.
RUN --mount=type=cache,target=/root/.npm npm ci --ignore-scripts
COPY web/ ./
RUN --mount=type=cache,target=/src/web/.next/cache npm run build:static

# ------------------------------------------------------------- Go binary ---
# Pinned to the exact Go release go.mod requires. The official image sets
# GOTOOLCHAIN=local, so a floating 1.26 tag that lags go.mod fails the build;
# bump this together with the go line in go.mod. The binary is CGO-free, so this
# stage runs on the build platform and cross-compiles to $TARGETARCH without QEMU.
FROM --platform=$BUILDPLATFORM golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Reuse the frontend built above; build.sh skips its own frontend step.
COPY --from=web /src/web/out ./server/webui/dist
ARG ARTEX_VERSION=dev
ARG ARTEX_REVISION=
ARG TARGETOS
ARG TARGETARCH
# Same flags as the release binaries job (ARTEX_COMPRESS=0, -trimpath,
# -X main.version), driven through build.sh so there is one build path.
RUN --mount=type=cache,target=/root/.cache/go-build \
    ARTEX_SKIP_FRONTEND=1 \
    ARTEX_SKIP_NPM_CI=1 \
    ARTEX_COMPRESS=0 \
    ARTEX_OUTPUT=/out/artex \
    ARTEX_BUILD_VERSION="${ARTEX_VERSION}" \
    ARTEX_REVISION="${ARTEX_REVISION}" \
    bash ./build.sh --target "${TARGETOS:-linux}/${TARGETARCH:-amd64}"
# The nmap of commands behind the scope guard (guardBinDir in server/scopeguard.go), and
# the program of the skill android-surface, which ARTEX keeps in its worker image.
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-amd64}" \
    go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/artex-nmap ./cmd/artex-android-surface

# ------------------------------------------------------- third-party tools ---
# Web-recon toolbox (drost-community take 1, #100): pinned release binaries, staged
# on the build platform and copied into /usr/local/bin of the runtime image so hunt
# workers can run them directly through their Bash tool. Versions pinned per tool;
# upgrade deliberately.
#
# Every archive is verified against a SHA-256 written down here, per asset and per
# architecture, not against the *_checksums.txt of its own GitHub release. Checking
# against that file catches a corrupted or swapped download and a moved tag, but the
# digest and the artifact it describes come from the same publisher and the same
# release: a replacement asset and a replacement checksums file agree with each
# other and the build passes. Pinning the digest here moves that decision out of the
# build, so a swapped asset fails unless the diff that swaps it also changes the
# digest a reviewer reads.
#
# Cost: a version bump is now three edits (the version ARG and the two digests), and
# a publisher re-uploading an asset under the same tag breaks the build until the
# digest is bumped on purpose. That is the trade: the build stops trusting the
# channel it downloads from.
#
# sqlmap has no release binaries: it is a shallow clone of a pinned tag, checked
# against the expected commit, which is the same idea.
FROM --platform=$BUILDPLATFORM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS tools
ARG TARGETARCH
ARG NUCLEI_VERSION=v3.11.1
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
ARG HTTPX_VERSION=v1.12.0
ARG HTTPX_SHA256_AMD64=9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76
ARG HTTPX_SHA256_ARM64=fd7b123c1dfbc3d69f19f524e4eebcd6ec06b9a6cbd56813c76f11645197331e
ARG SUBFINDER_VERSION=v2.17.0
ARG SUBFINDER_SHA256_AMD64=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37
ARG SUBFINDER_SHA256_ARM64=24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190
ARG KATANA_VERSION=v1.8.0
ARG KATANA_SHA256_AMD64=cb027ae99d0757061b70c07a15c7a80f62c5a535ab52c4a329f80c4b0a7309d2
ARG KATANA_SHA256_ARM64=80e269210727a855511ffac8dfb01297b2344742acec71a35e8ba4a67a90f0f2
ARG FFUF_VERSION=v2.3.0
ARG FFUF_SHA256_AMD64=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb
ARG FFUF_SHA256_ARM64=e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8
ARG DALFOX_VERSION=v3.2.4
ARG DALFOX_SHA256_AMD64=c11cfd2f8261973f0a2a2a1eba5a147ce77712a29acfa6343f9847fb8bb7eca2
ARG DALFOX_SHA256_ARM64=fd56b0b7da2d06868cd73b504f41d21314629feffcd5bdc97718db1c9dd2fa70
ARG SQLMAP_VERSION=1.9.9
ARG SQLMAP_COMMIT=cceda39208b5aad478de2c3f731df4239d9881f6
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git unzip \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) PD_ARCH=amd64; FFUF_ARCH=amd64; DALFOX_ARCH=x86_64; \
             NUCLEI_SUM="$NUCLEI_SHA256_AMD64"; HTTPX_SUM="$HTTPX_SHA256_AMD64"; \
             SUBFINDER_SUM="$SUBFINDER_SHA256_AMD64"; KATANA_SUM="$KATANA_SHA256_AMD64"; \
             FFUF_SUM="$FFUF_SHA256_AMD64"; DALFOX_SUM="$DALFOX_SHA256_AMD64" ;; \
      arm64) PD_ARCH=arm64; FFUF_ARCH=arm64; DALFOX_ARCH=aarch64; \
             NUCLEI_SUM="$NUCLEI_SHA256_ARM64"; HTTPX_SUM="$HTTPX_SHA256_ARM64"; \
             SUBFINDER_SUM="$SUBFINDER_SHA256_ARM64"; KATANA_SUM="$KATANA_SHA256_ARM64"; \
             FFUF_SUM="$FFUF_SHA256_ARM64"; DALFOX_SUM="$DALFOX_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out; \
    fetch() { base="$1"; asset="$2"; want="$3"; name="$4"; \
      rm -rf /tmp/t; mkdir -p /tmp/t/x; \
      curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 "$base/$asset" -o "/tmp/t/$asset"; \
      if [ -z "$want" ]; then echo "no pinned digest for $asset" >&2; exit 1; fi; \
      got="$(sha256sum "/tmp/t/$asset" | cut -d' ' -f1)"; \
      if [ "$want" != "$got" ]; then echo "checksum mismatch for $asset: want $want got $got" >&2; exit 1; fi; \
      case "$asset" in *.zip) unzip -q "/tmp/t/$asset" -d /tmp/t/x ;; *) tar -xzf "/tmp/t/$asset" -C /tmp/t/x ;; esac; \
      find /tmp/t/x -type f -name "$name" -exec install -m 0755 {} /out/ \; ; \
      [ -x "/out/$name" ] || { echo "$name not found in $asset" >&2; exit 1; }; \
      rm -rf /tmp/t; }; \
    gh="https://github.com"; \
    fetch "$gh/projectdiscovery/nuclei/releases/download/$NUCLEI_VERSION" \
      "nuclei_${NUCLEI_VERSION#v}_linux_${PD_ARCH}.zip" "$NUCLEI_SUM" nuclei; \
    fetch "$gh/projectdiscovery/httpx/releases/download/$HTTPX_VERSION" \
      "httpx_${HTTPX_VERSION#v}_linux_${PD_ARCH}.zip" "$HTTPX_SUM" httpx; \
    fetch "$gh/projectdiscovery/subfinder/releases/download/$SUBFINDER_VERSION" \
      "subfinder_${SUBFINDER_VERSION#v}_linux_${PD_ARCH}.zip" "$SUBFINDER_SUM" subfinder; \
    fetch "$gh/projectdiscovery/katana/releases/download/$KATANA_VERSION" \
      "katana_${KATANA_VERSION#v}_linux_${PD_ARCH}.zip" "$KATANA_SUM" katana; \
    fetch "$gh/ffuf/ffuf/releases/download/$FFUF_VERSION" \
      "ffuf_${FFUF_VERSION#v}_linux_${FFUF_ARCH}.tar.gz" "$FFUF_SUM" ffuf; \
    fetch "$gh/hahwul/dalfox/releases/download/$DALFOX_VERSION" \
      "dalfox-${DALFOX_VERSION}-linux-${DALFOX_ARCH}-musl.tar.gz" "$DALFOX_SUM" dalfox; \
    git clone --quiet --depth 1 --branch "$SQLMAP_VERSION" https://github.com/sqlmapproject/sqlmap /opt/sqlmap; \
    commit="$(git -C /opt/sqlmap rev-parse HEAD)"; \
    if [ "$commit" != "$SQLMAP_COMMIT" ]; then echo "sqlmap commit mismatch: want $SQLMAP_COMMIT got $commit" >&2; exit 1; fi; \
    rm -rf /opt/sqlmap/.git; \
    mkdir /opt/nuclei; mv /out/nuclei /opt/nuclei/nuclei

# -------------------------------------------------------- nuclei templates ---
# nuclei ships no templates in the binary: on first run it clones
# projectdiscovery/nuclei-templates into $HOME/nuclei-templates. Where the process
# cannot reach github.com that install fails softly — it logs "nuclei-templates are
# not installed, installing...", then "no templates found in path", and exits 0, so a
# scan starts with an empty template set and looks like a broken tool. That is the
# normal case behind an egress allowlist, and the case for every agent-run scan: the
# executor's HOME is /app/data/exec-home, not the root-owned home the image is
# built with. Bake the set at a fixed path instead, and point nuclei at it with
# NUCLEI_TEMPLATES_DIR in the runtime stage, so the lookup does not depend on HOME or
# on which user the process runs as. Tag and commit are both pinned and asserted: a
# moved tag fails the build rather than silently changing the template set.
ARG NUCLEI_TEMPLATES_VERSION=v10.5.1
ARG NUCLEI_TEMPLATES_COMMIT=79fb682760ab3d5b0e22afbb44709353cbebf023
RUN set -eux; \
    git clone --quiet --depth 1 --branch "$NUCLEI_TEMPLATES_VERSION" \
      https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates; \
    commit="$(git -C /opt/nuclei-templates rev-parse HEAD)"; \
    if [ "$commit" != "$NUCLEI_TEMPLATES_COMMIT" ]; then echo "nuclei-templates commit mismatch: want $NUCLEI_TEMPLATES_COMMIT got $commit" >&2; exit 1; fi; \
    rm -rf /opt/nuclei-templates/.git; \
    count="$(find /opt/nuclei-templates -name '*.yaml' | wc -l)"; \
    echo "baked nuclei templates: $count"; \
    test "$count" -gt 10000

# ---------------------------------------------------------------- runtime ---
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
ARG TARGETARCH
# ping loses its file capability: compose drops NET_RAW from the container, and a
# program whose file capability is outside that set cannot start at all. ping works
# without it through Docker's unprivileged ICMP sockets.
# nftables: the engine installs the scope guard's firewall rules at start.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates nftables ripgrep curl wget vim-tiny git jq unzip xz-utils file \
      dnsutils iputils-ping netcat-openbsd whois nmap iproute2 \
      openssh-client openssl sqlite3 xxd \
    && cp /bin/ping /tmp/ping && mv /tmp/ping /bin/ping \
    && rm -rf /var/lib/apt/lists/*
# Python packages needed by agent-generated scripts, installed from a fully
# hashed lock (requirements-system.lock, 14 packages, generated for CPython 3.12).
COPY requirements-system.lock /tmp/requirements-system.lock
RUN pip install --no-cache-dir --break-system-packages --require-hashes -r /tmp/requirements-system.lock \
    && rm -f /tmp/requirements-system.lock \
    && python -c 'import requests, bs4, lxml, urllib3, yaml, jinja2, colorama, tqdm'
# Node 22 from the official nodejs.org tarball: bookworm's apt nodejs is 18,
# Playwright requires >=20, and 20 is end-of-life. 22 matches the CI and release
# workflows. Verified against a digest pinned here rather than against the fetched
# SHASUMS256.txt, for the reason given at the tools stage.
ARG NODE_VERSION=22.23.4
ARG NODE_SHA256_AMD64=1805bcd35e6815559bd2eb97db438d3fdb0eb3a5e6a977b7c1badca76337e9ce
ARG NODE_SHA256_ARM64=6287aa46b6c375d816e63ae66d024fbbfd70404825aabdfdf898a970871d2f4b
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) NODE_ARCH=x64; want="$NODE_SHA256_AMD64" ;; \
      arm64) NODE_ARCH=arm64; want="$NODE_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    base="https://nodejs.org/dist/v${NODE_VERSION}"; \
    asset="node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz"; \
    curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 "$base/$asset" -o "/tmp/$asset"; \
    [ -n "$want" ] || { echo "no pinned digest for $asset" >&2; exit 1; }; \
    got="$(sha256sum "/tmp/$asset" | cut -d' ' -f1)"; \
    if [ "$want" != "$got" ]; then echo "checksum mismatch for $asset: want $want got $got" >&2; exit 1; fi; \
    tar -xJf "/tmp/$asset" -C /usr/local --strip-components=1 --no-same-owner; \
    rm -f "/tmp/$asset"; \
    node --version; npm --version
# Pinned, checksum-verified recon binaries and the sqlmap checkout from the tools stage,
# plus the baked nuclei template set (see the tools stage for why it is baked).
COPY --from=tools /out/ /usr/local/bin/
COPY --from=tools /opt/nuclei /opt/nuclei
COPY --from=tools /opt/sqlmap /opt/sqlmap
COPY --from=tools /opt/nuclei-templates /opt/nuclei-templates
# Bundled ffuf wordlists (curated, offline-first): the agent gets a working
# -w path with no download at runtime, which would fail under an egress
# allowlist. Same files as ./wordlists/ in the checkout and release zips.
COPY wordlists/ /opt/wordlists/
# Read by nuclei in preference to $HOME/nuclei-templates, so root and the executor
# resolve the same set. The directory stays root-owned and world-readable; scans
# never need to write to it. The second variable keeps the set frozen: without it a
# start with network access runs the routine template update against the public
# repository, which rewrites the baked tree (and, on a slow link, adds tens of MB to
# the writable layer for a result the bake already provides).
ENV NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates \
    DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true \
    WORDLISTS_DIR=/opt/wordlists \
    FFUF_WORDLISTS_DIR=/opt/wordlists
# The two nuclei variables do not reach agent processes, whose environment is an
# allowlist (server/execenv_unix.go), so /usr/local/bin/nuclei is a wrapper that sets
# them again; the check runs with an empty environment to prove it.
# -duc is what keeps this a check rather than an update: `nuclei -tl` runs the
# automatic nuclei/templates update check first, so it could replace the pinned set
# with the latest release inside the layer we are about to inspect.
RUN set -eux; \
    ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap; \
    printf '%s\n' '#!/bin/sh' \
      "export NUCLEI_TEMPLATES_DIR=$NUCLEI_TEMPLATES_DIR DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true" \
      'exec /opt/nuclei/nuclei "$@"' > /usr/local/bin/nuclei; \
    chmod 0755 /usr/local/bin/nuclei; \
    nuclei -version >/dev/null; httpx -version; subfinder -version; katana -version; \
    ffuf -V >/dev/null; dalfox --version >/dev/null; sqlmap --version >/dev/null; \
    templates="$(env -i PATH="$PATH" HOME=/tmp nuclei -tl -silent -duc | wc -l)"; \
    echo "nuclei templates visible at build time: $templates"; \
    test "$templates" -gt 10000; \
    echo "bundled wordlists:"; ls -l /opt/wordlists/; \
    test -f /opt/wordlists/common.txt; \
    test -f /opt/wordlists/api.txt; \
    test -f /opt/wordlists/subdomains.txt; \
    test -f /opt/wordlists/params.txt; \
    wc -l /opt/wordlists/*.txt; \
    find /tmp -mindepth 1 -delete

# Preinstall Playwright MCP, CLI, and browser manager into /opt/playwright from
# the checked-in lockfile (docker/playwright/package-lock.json) and link their
# CLIs into /usr/local/bin so no network download is needed at runtime.
# @playwright/mcp: the seeded browser MCP runs the playwright-mcp binary directly.
# `npx @playwright/mcp` is not used: it queries the npm registry on every start even
# with the package installed locally.
# @playwright/cli: provides playwright-cli, verified with --help right after install.
# Then preinstall chromium plus its system dependencies via --with-deps.
# @playwright/mcp and @playwright/cli depend on their own playwright-core version,
# which can expect a different Chromium build than playwright@PLAYWRIGHT_VERSION
# installs, so that build is installed as well (second install line); without it
# neither can launch a browser. All three packages are pinned; upgrade deliberately
# (updating both the ARGs below and docker/playwright/package*.json together).
# Each pin must bundle Chromium 157.0.8103.50 or later (the pins below all bundle
# 159.0.8154.6, Playwright revision 1255), and server/playwright_pins_test.go
# refuses older ones.
ARG PLAYWRIGHT_MCP_VERSION=0.0.86
ARG PLAYWRIGHT_CLI_VERSION=0.1.25
ARG PLAYWRIGHT_VERSION=1.65.1
COPY docker/playwright/package.json docker/playwright/package-lock.json /opt/playwright/
# npm ci verifies every locked package (including transitive playwright-core)
# against its SRI integrity digest without executing lifecycle scripts.
# playwright-core's exports map hides cli.js from require.resolve, so invoke the
# linked .bin/playwright-core binary instead: prefer the nested copy under
# @playwright/mcp when present and otherwise use the hoisted top-level binary,
# plus any distinct nested copy under @playwright/cli.
RUN set -eux; \
    npm ci --prefix /opt/playwright --omit=dev --ignore-scripts --no-audit --no-fund; \
    for spec in \
      "@playwright/mcp:${PLAYWRIGHT_MCP_VERSION}" \
      "@playwright/cli:${PLAYWRIGHT_CLI_VERSION}" \
      "playwright:${PLAYWRIGHT_VERSION}"; do \
      pkg="${spec%%:*}"; want="${spec##*:}"; \
      got="$(node -p "require('/opt/playwright/node_modules/${pkg}/package.json').version")"; \
      if [ "${got}" != "${want}" ]; then \
        echo "${pkg} version mismatch: package-lock installed ${got}, ARG wants ${want}" >&2; \
        exit 1; \
      fi; \
    done; \
    ln -sf /opt/playwright/node_modules/.bin/playwright /usr/local/bin/playwright; \
    ln -sf /opt/playwright/node_modules/.bin/playwright-cli /usr/local/bin/playwright-cli; \
    ln -sf /opt/playwright/node_modules/.bin/playwright-mcp /usr/local/bin/playwright-mcp; \
    playwright --version; \
    playwright-cli --help >/dev/null; \
    playwright-mcp --help >/dev/null; \
    playwright install --with-deps chromium; \
    if [ -x /opt/playwright/node_modules/@playwright/mcp/node_modules/.bin/playwright-core ]; then \
      /opt/playwright/node_modules/@playwright/mcp/node_modules/.bin/playwright-core install chromium; \
    else \
      /opt/playwright/node_modules/.bin/playwright-core install chromium; \
    fi; \
    if [ -x /opt/playwright/node_modules/@playwright/cli/node_modules/.bin/playwright-core ]; then \
      /opt/playwright/node_modules/@playwright/cli/node_modules/.bin/playwright-core install chromium; \
    fi; \
    npm cache clean --force; \
    rm -rf /var/lib/apt/lists/*
# Agent processes run as the executor with HOME and XDG_CACHE_HOME in the data
# directory (server/execpriv_unix.go); the browsers installed above stay in root's
# cache, which /root's 0711 lets the executor reach.
ENV PLAYWRIGHT_BROWSERS_PATH=/root/.cache/ms-playwright
# playwright-cli opens Google Chrome unless told otherwise, and the image has only
# Chromium. Agents reach the web through the recording proxy on loopback, whose CA
# Chromium does not know, so every https page would fail: the browser accepts the
# proxy's certificates while that proxy is set, and only then. A wrapper sets both,
# for the reason given at nuclei; the check opens an untrusted https page on loopback
# with an environment as empty as an agent's.
RUN set -eux; \
    cli="$(readlink -f /usr/local/bin/playwright-cli)"; \
    rm /usr/local/bin/playwright-cli; \
    printf '%s\n' '#!/bin/sh' \
      'export PLAYWRIGHT_MCP_BROWSER="${PLAYWRIGHT_MCP_BROWSER:-chromium}"' \
      'case "${HTTPS_PROXY:-}" in http://*127.0.0.1:*) export PLAYWRIGHT_MCP_IGNORE_HTTPS_ERRORS=true ;; esac' \
      "exec node $cli \"\$@\"" > /usr/local/bin/playwright-cli; \
    chmod 0755 /usr/local/bin/playwright-cli; \
    cd /tmp; \
    openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost -keyout k.pem -out c.pem 2>/dev/null; \
    openssl s_server -accept 8443 -key k.pem -cert c.pem -www >/dev/null 2>&1 & server=$!; \
    env -i PATH="$PATH" HOME=/tmp PLAYWRIGHT_BROWSERS_PATH="$PLAYWRIGHT_BROWSERS_PATH" HTTPS_PROXY=http://127.0.0.1:9 \
      sh -c 'playwright-cli open https://localhost:8443/ && playwright-cli close' > out; \
    cat out; if grep -q '### Error' out; then exit 1; fi; kill $server; \
    find /tmp -mindepth 1 -delete
# bbot, the program of the skill bbot-recon (blacklanternsecurity/bbot, AGPL-3.0; a
# program of its own, not linked code). Own venv to isolate it from the image python,
# installed from a fully hashed lock (requirements-bbot.lock, 60 packages, generated for
# CPython 3.12). Module dependencies are preinstalled (--install-all-deps) so scans never
# need pip at runtime, which the scope guard would refuse. The lock pins the base
# install; bbot's module extras are still resolved by --install-all-deps. The two
# modules that guess passwords are left out, and its Chromium is the one above.
#
# orjson <= 3.13.0 is unpatched (CVE-2026-111182, CVE-2026-111186,
# CVE-2026-111189). Trail of Bits' meteorjson fork keeps the 3.13 API and fixes
# the reported flaws; meteorjson-orjson installs a .pth import hook so bbot's
# `import orjson` resolves to meteorjson. orjson itself is removed after bbot's
# own dependency install; the assertion below fails the build if the hook is not
# in effect.
#
# bbot keeps its tools and downloads in the home of its user. Here that is
# /opt/bbot/home, and /usr/local/bin/bbot is a wrapper that starts an agent's home with
# them. The dry run fetches the lists some modules want at each start, and tries again
# when a server does not answer; the check without a network below has the last word.
ARG BBOT_VERSION=3.1.0
COPY requirements-bbot.lock requirements-bbot-meteorjson.lock /tmp/
RUN set -eux; \
    python -m venv /opt/bbot; \
    /opt/bbot/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements-bbot.lock; \
    /opt/bbot/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements-bbot-meteorjson.lock; \
    /opt/bbot/bin/python -c 'import bbot, sys; assert bbot.__version__ == sys.argv[1], bbot.__version__' "$BBOT_VERSION"; \
    modules="$(/opt/bbot/bin/python -c 'import bbot, os; print(os.path.dirname(bbot.__file__))')/modules"; \
    rm "$modules/legba.py" "$modules/medusa.py"; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then sed -i 's/linux-x64/linux-arm64/g' "$modules/retirejs.py"; fi; \
    export HOME=/opt/bbot/home PIP_NO_CACHE_DIR=1; \
    mkdir -p "$HOME/.bbot/tools"; \
    ln -s /root/.cache/ms-playwright/chromium-*/chrome-linux* "$HOME/.bbot/tools/chrome-linux"; \
    /opt/bbot/bin/bbot -y --install-all-deps; \
    /opt/bbot/bin/pip uninstall -y orjson; \
    /opt/bbot/bin/python -c 'import orjson, meteorjson; assert orjson is meteorjson, orjson.__file__'; \
    for pause in 10 20 40 60 0; do \
      /opt/bbot/bin/bbot --dry-run -y --no-deps -c interactsh_disable=true -t example.com \
        -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs > /tmp/bbot-seed.log 2>&1 || true; \
      cat /tmp/bbot-seed.log; \
      grep -q 'hard-failed' /tmp/bbot-seed.log || break; \
      sleep "$pause"; \
    done; \
    printf '%s\n' '#!/bin/sh' 'from=/opt/bbot/home' \
      'if [ ! -d "$HOME/.bbot" ]; then' \
      '  mkdir -p "$HOME/.bbot/tools" "$HOME/.cache"' \
      '  ln -s $from/.bbot/tools/* "$HOME/.bbot/tools/"' \
      '  cp -r $from/.bbot/cache "$HOME/.bbot/"' \
      '  cp -r $from/.cache/* "$HOME/.cache/"' \
      'fi' 'exec /opt/bbot/bin/bbot "$@"' > /usr/local/bin/bbot; \
    chmod 0755 /usr/local/bin/bbot; \
    cd "$HOME"; rm -rf .npm .ansible /var/lib/apt/lists/*; \
    cd .bbot; rm -rf cache/depsinstaller tools/sudo_askpass.py logs scans temp; \
    find /tmp -mindepth 1 -delete
WORKDIR /app
# A passwd and group entry for the agent executor (the default -exec-uid and
# -exec-gid, 10001). Agent processes and stdio MCP servers run as that uid, and
# programs that look their own user up refuse to start without an entry: ssh
# exits with "No user exists for uid 10001". The home is the executor home the
# server prepares under the data directory. A custom -exec-uid needs its own entry.
RUN groupadd --gid 10001 artex-exec \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /app/data/exec-home \
       --shell /usr/sbin/nologin artex-exec
# Binary compiled from source in the build stage above.
COPY --from=build /out/artex /app/artex
COPY --from=build /out/artex-nmap /app/guard-bin/nmap
COPY --from=build /out/artex-android-surface /usr/local/bin/
# Daemon startup script: relaunches the process after a crash and forwards SIGTERM
# to artex — docker stop only signals PID 1; without forwarding, artex never receives it,
# cannot shut down gracefully, and is hard-killed by SIGKILL after 10 seconds.
COPY start.sh /app/start.sh
RUN chmod 0711 /app \
    && chmod +x /app/artex /app/start.sh \
    && mkdir -p -m 0700 /app/keys \
    && chmod 0711 /root
# No setuid or setgid programs (su, passwd, mount, chrome_sandbox, ...): an
# agent process runs as the executor and must not regain root through one, even
# when the container runs without compose's no-new-privileges.
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} +
# An agent starts bbot as an ordinary user, behind the scope guard: nothing may be left to fetch.
RUN --network=none set -eux; \
    setpriv --reuid nobody --regid nogroup --clear-groups env -i PATH="$PATH" HOME=/tmp/home \
      bbot --dry-run -y --no-deps --no-color -c interactsh_disable=true -t example.com \
      -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs > /tmp/bbot-dry.log 2>&1 || true; \
    cat /tmp/bbot-dry.log; \
    grep -q 'Setup succeeded' /tmp/bbot-dry.log; \
    if grep -qE 'Installing|ERRR|CRIT' /tmp/bbot-dry.log; then exit 1; fi; \
    find /tmp -mindepth 1 -delete
COPY skills/ /app/skills/
# Declared last: an ARG is part of the cache key of every RUN after it, and the
# revision changes on each commit, so declaring it earlier rebuilt the whole stage.
ARG ARTEX_VERSION=dev
ARG ARTEX_REVISION=
LABEL org.opencontainers.image.title="AutoAR hunt engine" \
      org.opencontainers.image.description="Modified copy of ARTEX, the engine behind AutoAR's hunts" \
      org.opencontainers.image.source="https://github.com/h0tak88r/AutoAR" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${ARTEX_VERSION}" \
      org.opencontainers.image.revision="${ARTEX_REVISION}"
# The license travels with the image.
COPY LICENSE /app/LICENSE
# start.sh keeps the skills here, on the data volume, so the ones created or edited
# in the web app survive an image update; /app/skills is the shipped set it copies from.
# The key directory is outside data/, which the file manager browses.
ENV ARTEX_SKILL_DIR=/app/data/skills \
    ARTEX_JWT_KEY_DIR=/app/keys
# data/: traffic index, task files, transcripts, skills. keys/: jwt.key, secret.key.
VOLUME ["/app/data", "/app/keys"]
EXPOSE 8787
# start_period covers the first start, which creates the whole database schema.
HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=90s \
  CMD curl -fsS http://127.0.0.1:8787/api/health >/dev/null || exit 1
ENTRYPOINT ["/app/start.sh"]
# The recording proxy is for the agents in this container only: loopback.
CMD ["-addr", ":8787", "-proxy", "127.0.0.1:8788"]
