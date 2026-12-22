# syntax=docker/dockerfile:1.7
#
# Images for the local DeleMAS deployment (see compose.yaml).
#
#   chain : Foundry (anvil/forge/cast) from the official release archive,
#           verified by SHA-256, plus the compiled trust contracts.
#   app   : Node runtime with the PoC sources, pinned npm dependencies and the
#           two native Rust addons (Engineer issuer, Gateway verifier).
#
# Optional corporate-proxy support for builds: pass a CA bundle as the build
# secret "extra_ca". Without it nothing changes.

# Full (non-slim) image: it ships OpenSSL 3, required by the native Rust addons.
# Pinned by digest (official images; digests checked against the public
# mirror mirror.gcr.io on 2026-12-04). Override the ARGs to update them.
ARG NODE_IMAGE=node:22.15.0-bookworm@sha256:a1f1274dadd49738bcd4cf552af43354bb781a7e9e3bc984cfeedc55aba2ddd8
ARG RUST_IMAGE=rust:1.99.0-bookworm@sha256:114c7a4425406451c2866b6aafe69fe29b1b298832db1277d411ac73c82d04d6
ARG CHAIN_BASE_IMAGE=buildpack-deps:bookworm-curl@sha256:47829a8a72a39ce95fd43d0676572a3e6b7488caa2d6cadae9fe90b0ff77e755

# ---------------------------------------------------------------- chain ----
FROM ${CHAIN_BASE_IMAGE} AS chain
ARG FOUNDRY_VERSION=v1.8.4
ARG FOUNDRY_SHA256=699e2207a6a9b27ca17c48c81e56f1677ed9c58b623b59128b4e15ec9da0625e
# Solidity compiler pinned to blockchain/foundry.toml (0.8.24), official
# static build from the ethereum/solidity GitHub release.
ARG SOLC_VERSION=v0.8.24
ARG SOLC_SHA256=fb03a29a517452b9f12bcf459ef37d0a543765bb3bbc911e70a87d6a37c30d5f
RUN --mount=type=secret,id=extra_ca,required=false \
    set -eu; \
    if [ -f /run/secrets/extra_ca ]; then CA=/run/secrets/extra_ca; else CA=/etc/ssl/certs/ca-certificates.crt; fi; \
    curl --proto '=https' --tlsv1.2 -fsSL --cacert "$CA" --retry 5 -o /tmp/foundry.tgz \
      "https://github.com/foundry-rs/foundry/releases/download/${FOUNDRY_VERSION}/foundry_${FOUNDRY_VERSION}_linux_amd64.tar.gz"; \
    echo "${FOUNDRY_SHA256}  /tmp/foundry.tgz" | sha256sum -c -; \
    tar -xzf /tmp/foundry.tgz -C /usr/local/bin --no-same-owner forge cast anvil; \
    rm /tmp/foundry.tgz; \
    curl --proto '=https' --tlsv1.2 -fsSL --cacert "$CA" --retry 5 -o /usr/local/bin/solc \
      "https://github.com/ethereum/solidity/releases/download/${SOLC_VERSION}/solc-static-linux"; \
    echo "${SOLC_SHA256}  /usr/local/bin/solc" | sha256sum -c -; \
    chmod 0755 /usr/local/bin/solc; \
    useradd --uid 1000 --create-home chain
# Foundry uses the pinned local compiler and never downloads one at runtime.
ENV FOUNDRY_SOLC=/usr/local/bin/solc FOUNDRY_OFFLINE=true
WORKDIR /work
COPY --chown=chain:chain blockchain/foundry.toml blockchain/foundry.toml
COPY --chown=chain:chain blockchain/src blockchain/src
COPY --chown=chain:chain blockchain/scripts blockchain/scripts
COPY --chown=chain:chain poc/scripts/bootstrap-trust.sh poc/scripts/bootstrap-trust.sh
COPY --chown=chain:chain deploy/bootstrap/trust-bootstrap.sh deploy/bootstrap/trust-bootstrap.sh
USER chain
# Compile the contracts once at build time.
RUN cd blockchain && forge build
ENTRYPOINT []

# ----------------------------------------------------------- docker-cli ----
# Docker CLI only (no daemon), used by the Runner service to start isolated
# test containers through the host socket mounted into THAT service only.
# Docker publishes no checksum file for static builds: this SHA-256 was taken
# from the HTTPS download of the official archive and is pinned here.
FROM ${CHAIN_BASE_IMAGE} AS docker-cli
ARG DOCKER_CLI_VERSION=28.5.1
ARG DOCKER_CLI_SHA256=5c0d19f31fece1accd0358bb8cff591fe25d7b6cba19f0fd412cbfdc07f75ff6
RUN --mount=type=secret,id=extra_ca,required=false \
    set -eu; \
    if [ -f /run/secrets/extra_ca ]; then CA=/run/secrets/extra_ca; else CA=/etc/ssl/certs/ca-certificates.crt; fi; \
    curl --proto '=https' --tlsv1.2 -fsSL --cacert "$CA" --retry 5 -o /tmp/docker.tgz \
      "https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_CLI_VERSION}.tgz"; \
    echo "${DOCKER_CLI_SHA256}  /tmp/docker.tgz" | sha256sum -c -; \
    tar -xzf /tmp/docker.tgz -C /tmp --no-same-owner docker/docker; \
    install -m 0755 /tmp/docker/docker /usr/local/bin/docker; \
    rm -rf /tmp/docker /tmp/docker.tgz

# ----------------------------------------------------------- rust-build ----
FROM ${RUST_IMAGE} AS rust-build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY services/delemas-adapter services/delemas-adapter
COPY services/delemas-core-node services/delemas-core-node
COPY services/delemas-engineer-node services/delemas-engineer-node
RUN --mount=type=secret,id=extra_ca,required=false \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/services/delemas-core-node/target \
    --mount=type=cache,target=/src/services/delemas-engineer-node/target \
    set -eu; \
    if [ -f /run/secrets/extra_ca ]; then export CARGO_HTTP_CAINFO=/run/secrets/extra_ca SSL_CERT_FILE=/run/secrets/extra_ca; fi; \
    cargo build --release --locked --manifest-path services/delemas-engineer-node/Cargo.toml; \
    cargo build --release --locked --manifest-path services/delemas-core-node/Cargo.toml; \
    mkdir -p /out; \
    cp services/delemas-engineer-node/target/release/libdelemas_engineer_node.so /out/delemas-engineer.node; \
    cp services/delemas-core-node/target/release/libdelemas_core_node.so /out/delemas-core.node

# ------------------------------------------------------- capagent-build ----
# Comparison platform only. Builds the Node-API binding over the original
# CapAgent library (Yan-ice/CapAgent, pinned revision) with the two declared
# patches of services/capagent-node/patches, fetched at
# build time and never committed or redistributed by this repository. See
# services/capagent-node/README.md and docs/CAPAGENT_INTEGRATION.md.
FROM ${NODE_IMAGE} AS capagent-build
ARG CAPAGENT_COMMIT=b335d83cfb7e5ad069062d13386f9fa710cd31d6
WORKDIR /capagent
COPY services/capagent-node services/capagent-node
RUN --mount=type=secret,id=extra_ca,required=false \
    set -eu; \
    if [ -f /run/secrets/extra_ca ]; then git config --global http.sslCAInfo /run/secrets/extra_ca; fi; \
    CAPAGENT_COMMIT="$CAPAGENT_COMMIT" NODE_INCLUDE=/usr/local/include/node \
      services/capagent-node/build.sh /out

# ------------------------------------------------------------------ app ----
FROM ${NODE_IMAGE} AS app
ENV NODE_ENV=production
WORKDIR /app
# Source commit recorded in experimental manifests (build argument, not a secret).
ARG DELEMAS_SOURCE_COMMIT=unrecorded
RUN printf '%s\n' "${DELEMAS_SOURCE_COMMIT}" > /app/BUILD_COMMIT
COPY --chown=node:node poc poc
COPY --chown=node:node blockchain/did-client blockchain/did-client
COPY --chown=node:node deploy deploy
RUN --mount=type=secret,id=extra_ca,required=false \
    set -eu; \
    if [ -f /run/secrets/extra_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/extra_ca; fi; \
    npm --prefix poc ci --ignore-scripts --no-audit --no-fund; \
    npm --prefix blockchain/did-client ci --ignore-scripts --no-audit --no-fund; \
    npm cache clean --force; \
    chown -R node:node poc blockchain
COPY --from=rust-build --chown=node:node /out/delemas-engineer.node \
     poc/packages/orchestrator-runtime/src/native/delemas-engineer.node
COPY --from=rust-build --chown=node:node /out/delemas-core.node \
     poc/apps/gateway/src/native/delemas-core.node
COPY --from=capagent-build --chown=node:node /out/capagent.node \
     poc/packages/capagent-mechanism/native/capagent.node
COPY --from=capagent-build --chown=node:node /out/BUILD_INFO \
     poc/packages/capagent-mechanism/native/BUILD_INFO
# Mount points prepared with the runtime user as owner, so named volumes
# initialised from this image are writable by uid 1000.
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
RUN mkdir -p /config /state /staging && chown node:node /config /state /staging
USER node
EXPOSE 8700
CMD ["node", "--experimental-strip-types", "--disable-warning=ExperimentalWarning", "poc/engineer-console/src/server.mjs"]
