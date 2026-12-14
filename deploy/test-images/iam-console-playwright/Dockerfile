# syntax=docker/dockerfile:1.7
# Runner execution image for the IAM Console test profile.
#
# Chromium 1.63.0 and its system libraries come from the official Playwright
# image, pinned by digest. Node.js is replaced by the exact runtime the
# project declares (engines: node 22.15.0, npm 10.9.2), downloaded from
# nodejs.org and checked against its published SHA-256. Nothing here is
# chosen by an agent; the Engineer builds the image once and names it in the
# project profile. Every Runner execution still starts a fresh container from
# it and still runs `npm ci` and every validation phase.
#
#   docker build -t localhost/delemas-iam-console-runner:pw1.63.0-node22.15.0 \
#     deploy/test-images/iam-console-playwright
FROM mcr.microsoft.com/playwright:v1.63.0-noble@sha256:eff16c30e6f3f4af0a03fa4b706120d5e9b0891c344a27d64559aff5900a4a27

ARG TARGETARCH
ARG NODE_VERSION=22.15.0
ARG NODE_SHA256_AMD64=29d1c60c5b64ccdb0bc4e5495135e68e08a872e0ae91f45d9ec34fc135a17981
ARG NODE_SHA256_ARM64=c3582722db988ed1eaefd590b877b86aaace65f68746726c1f8c79d26e5cc7de

# Optional build secret "extra_ca": an extra trusted CA for a TLS-intercepting
# proxy (same convention as deploy/Dockerfile). Without it nothing changes.
RUN --mount=type=secret,id=extra_ca,required=false \
    set -eu; \
    if [ -f /run/secrets/extra_ca ]; then CA=/run/secrets/extra_ca; else CA=/etc/ssl/certs/ca-certificates.crt; fi; \
    case "${TARGETARCH:-amd64}" in \
      amd64) arch=x64; sum="$NODE_SHA256_AMD64" ;; \
      arm64) arch=arm64; sum="$NODE_SHA256_ARM64" ;; \
      *) echo "unsupported architecture ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    file="node-v${NODE_VERSION}-linux-${arch}.tar.gz"; \
    curl --proto '=https' --tlsv1.2 -fsSL --cacert "$CA" --retry 5 -o "/tmp/$file" "https://nodejs.org/dist/v${NODE_VERSION}/$file"; \
    echo "$sum  /tmp/$file" | sha256sum -c -; \
    rm -f /usr/bin/node /usr/bin/npm /usr/bin/npx /usr/bin/corepack; \
    rm -rf /usr/lib/node_modules/npm /usr/lib/node_modules/corepack; \
    tar -xzf "/tmp/$file" -C /usr/local --strip-components=1 --no-same-owner; \
    rm -f "/tmp/$file"; \
    test "$(node --version)" = "v${NODE_VERSION}"; \
    test "$(npm --version)" = "10.9.2"; \
    test -d /ms-playwright/chromium-1243

# Browsers stay where the official image installed them.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
