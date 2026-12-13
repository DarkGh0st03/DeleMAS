#!/usr/bin/env bash
# Operator-side equivalent of the console's GitHub import (gitea.mjs
# importRepository): the containers have no GitHub egress in this sandbox.
# Same Gitea effects: private repo in the org, protected default branch,
# Gateway write collaborator, Runner read collaborator. Secrets never printed.
set -euo pipefail
OUTF=$(mktemp); trap 'rm -f "$OUTF"' EXIT
# Usage: operator-import.sh <local git checkout> <repository name>
SRC="$1"; NAME="$2"
cd "$(dirname "$0")/../../../.."
DC="${DC:-docker compose -f compose.yaml -f deploy/compose.scripted.yaml}"
val(){ $DC exec -T app sh -c "grep -E '^$1=' /config/local.env | head -1 | cut -d= -f2-"; }
U=$(val GITEA_ADMIN_USER); P=$(val GITEA_ADMIN_PASSWORD); ORG=$(val GITEA_ORG)
GW=$(val GITEA_GATEWAY_USER); RU=$(val GITEA_RUNNER_USER)
API=http://127.0.0.1:3000/api/v1
AUTH=$(printf '%s:%s' "$U" "$P" | base64 -w0)
call(){ curl -sS --noproxy '*' -o $OUTF -w '%{http_code}' -H "Authorization: Basic $AUTH" -H 'Content-Type: application/json' -X "$1" "$API$2" ${3:+-d "$3"}; }
c=$(call POST "/orgs/$ORG/repos" "{\"name\":\"$NAME\",\"private\":true,\"auto_init\":false}"); echo "create repo: $c"
BR=$(git -C "$SRC" rev-parse --abbrev-ref HEAD)
git -C "$SRC" -c http.extraHeader="Authorization: Basic $AUTH" -c http.proxy= push -q "http://127.0.0.1:3000/$ORG/$NAME.git" "HEAD:refs/heads/$BR" 2>&1 | grep -v "^remote:" || true
c=$(call PATCH "/repos/$ORG/$NAME" "{\"default_branch\":\"$BR\"}"); echo "default branch $BR: $c"
c=$(call POST "/repos/$ORG/$NAME/branch_protections" "{\"branch_name\":\"$BR\",\"enable_push\":false,\"enable_force_push\":false,\"required_approvals\":1,\"block_admin_merge_override\":true,\"dismiss_stale_approvals\":true,\"block_on_outdated_branch\":true}"); echo "protection: $c"
c=$(call PUT "/repos/$ORG/$NAME/collaborators/$GW" '{"permission":"write"}'); echo "gateway collaborator: $c"
c=$(call PUT "/repos/$ORG/$NAME/collaborators/$RU" '{"permission":"read"}'); echo "runner collaborator: $c"
c=$(call GET "/repos/$ORG/$NAME/branches/$BR"); echo "branch read: $c $(python3 -c "import json;print(json.load(open('$OUTF'))['commit']['id'])")"
