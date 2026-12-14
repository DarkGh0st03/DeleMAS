#!/usr/bin/env bash
# Compares the effective environment of the running app container with
# deploy/experiment/reference.env and prints the provenance of the stack.
# Exit status 1 if any reference variable differs.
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
echo "framework commit: $(git rev-parse HEAD) $( [ -z "$(git status --porcelain)" ] && echo clean || echo DIRTY)"
echo "app image: $(docker inspect --format '{{.Image}}' "$($C ps -q app)")"
$C exec -T app sh -c 'cat poc/packages/capagent-mechanism/native/BUILD_INFO 2>/dev/null || echo "CapAgent BUILD_INFO not found"'
$C exec -T app node -p '"node " + process.version + ", openssl " + process.versions.openssl'
exit $status
