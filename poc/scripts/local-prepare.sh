#!/usr/bin/env bash
# One-time (or after Rust/dependency changes) local preparation, run from WSL:
#
#   bash poc/scripts/local-prepare.sh
#
# 1. checks the required tools;
# 2. installs pinned Node dependencies (poc workspace + DID client);
# 3. builds the two native Rust addons exactly as the native CI does and
#    copies them where the Engineer core and the Gateway verifier load them.
#
# It does NOT start Docker services (use docker compose), does not
# create keys outside the gitignored runtime folders and never calls Gemini.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"
export PATH="$HOME/.foundry/bin:$HOME/.cargo/bin:$PATH"

case "$ROOT_DIR" in
  /mnt/*)
    echo "WARNING: the repository is on a Windows drive ($ROOT_DIR)." >&2
    echo "Clone it into the Linux file system (e.g. ~/DeleMAS): 0600 permissions and Unix sockets do not work on /mnt/c." >&2
    exit 1;;
esac

echo "== 1/3 Tools"
missing=0
for tool in node npm cargo rustc docker forge cast anvil git; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf '  %-7s %s\n' "$tool" "$("$tool" --version 2>/dev/null | head -1)"
  else
    echo "  $tool    MISSING" >&2; missing=1
  fi
done
if ! docker info >/dev/null 2>&1; then
  echo "  docker  the daemon is not responding: start Docker Desktop and enable the WSL integration" >&2
  missing=1
fi
[[ "$missing" == 0 ]] || { echo "Install the missing tools and try again." >&2; exit 1; }

echo "== 2/3 Node dependencies (versions pinned by the lockfiles)"
npm --prefix poc ci --ignore-scripts --no-audit --no-fund
npm --prefix blockchain/did-client ci --ignore-scripts --no-audit --no-fund

echo "== 3/3 Native Rust modules (the first run can take several minutes)"
cargo build --release --manifest-path services/delemas-engineer-node/Cargo.toml
cargo build --release --manifest-path services/delemas-core-node/Cargo.toml
mkdir -p poc/packages/orchestrator-runtime/src/native poc/apps/gateway/src/native
cp services/delemas-engineer-node/target/release/libdelemas_engineer_node.so \
  poc/packages/orchestrator-runtime/src/native/delemas-engineer.node
cp services/delemas-core-node/target/release/libdelemas_core_node.so \
  poc/apps/gateway/src/native/delemas-core.node

echo
echo "Preparation complete."
echo "Next step: docker compose up -d   (starts Gitea, OPA, Anvil and the console)"
