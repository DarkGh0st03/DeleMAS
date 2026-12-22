#!/usr/bin/env bash
# Compares the effective configuration of the running app container with the
# reference and prints the provenance of the stack: every variable of
# deploy/experiment/reference.env, and the CapAgent binding actually loaded
# (pinned commit, digests of the declared patches, conformance checks, grouped
# encoding) against this checkout. Exit status 1 if anything differs, so a
# campaign script that calls it cannot start with another configuration.
# With REQUIRE_SOURCE_COMMIT=1 (paid campaign) the image must also have been
# built from exactly the checked-out commit, and the checkout must be clean.
#   deploy/experiment/check-config.sh [reference.env]
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; REPO="$(cd "$HERE/../.." && pwd)"; cd "$REPO"
REF="${1:-$HERE/reference.env}"
C="docker compose"
[ -n "$($C ps -q app 2>/dev/null)" ] || { echo "app container not running"; exit 1; }
EFFECTIVE="$($C exec -T app env)"
status=0
while IFS='=' read -r k v; do
  case "$k" in ''|\#*) continue;; esac
  got="$(printf '%s\n' "$EFFECTIVE" | sed -n "s/^$k=//p" | head -1)"
  if [ "$got" = "$v" ]; then echo "ok        $k=$got"; else echo "MISMATCH  $k: expected '$v', effective '${got:-<unset>}'"; status=1; fi
done < "$REF"
# CapAgent binding inside the container, loaded by the adapter itself.
sha() { sha256sum "services/capagent-node/patches/$1.patch" | cut -d' ' -f1; }
expected="$(sed -n 's/^COMMIT=.*:-\([0-9a-f]*\)}$/\1/p' services/capagent-node/build.sh)|delemas-resource-size-v1 sha256:$(sha delemas-resource-size-v1); delemas-pool-init-v1 sha256:$(sha delemas-pool-init-v1)|root-node,leaf-validity|$(sed -n 's/^export const GROUPED_ENCODING = "\(.*\)";$/\1/p' poc/packages/capagent-mechanism/src/encoding.mjs)"
got="$($C exec -T app node --input-type=module -e '
  import {loadCapAgentBinding} from "/app/poc/packages/capagent-mechanism/src/mechanism.mjs";
  import {GROUPED_ENCODING} from "/app/poc/packages/capagent-mechanism/src/encoding.mjs";
  const b = loadCapAgentBinding();
  console.log([b.capagentCommit, b.capagentPatch, b.conformanceChecks.join(), GROUPED_ENCODING].join("|"));' 2>/dev/null)"
if [ "$got" = "$expected" ]; then echo "ok        CapAgent binding: $got"; else echo "MISMATCH  CapAgent binding: expected '$expected', effective '${got:-<not loaded>}'"; status=1; fi
built="$($C exec -T app cat /app/BUILD_COMMIT 2>/dev/null)"
if [ "$built" = "$(git rev-parse HEAD)" ] && [ -z "$(git status --porcelain --untracked-files=no)" ]; then echo "ok        image source commit: $built"
elif [ "${REQUIRE_SOURCE_COMMIT:-0}" = 1 ]; then echo "MISMATCH  image source commit: '${built:-<unknown>}', checkout $(git rev-parse HEAD) (or modified files)"; status=1
else echo "note      image source commit: '${built:-<unknown>}' differs from the checkout, or tracked files are modified"; fi
echo "framework commit: $(git rev-parse HEAD) $( [ -z "$(git status --porcelain)" ] && echo clean || echo DIRTY)"
echo "app image: $(docker inspect --format '{{.Image}}' "$($C ps -q app)")"
$C exec -T app sh -c 'cat poc/packages/capagent-mechanism/native/BUILD_INFO 2>/dev/null || echo "CapAgent BUILD_INFO not found"'
$C exec -T app node -p '"node " + process.version + ", openssl " + process.versions.openssl'
exit $status
