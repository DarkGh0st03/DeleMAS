#!/usr/bin/env bash
# Builds the CapAgent Node-API binding against the CapAgent library at a pinned
# commit, with TWO declared local patches applied in order at build time (see
# README): patches/delemas-resource-size-v1.patch (dimensional limits of
# restriction and parameter values) and patches/delemas-pool-init-v1.patch
# (the value pools of the first patch are not cleared in full). The CapAgent
# sources are fetched at build time and are never committed to this repository
# (licence not declared; see README).
#
#   services/capagent-node/build.sh OUT_DIR
#
# The library is compiled with the same sources and flags as the authors'
# CMake Release build (core/**/*.c, C11, -O3 -DNDEBUG then -O2 -Wall), plus
# -fPIC for linking into a shared Node-API module. cJSON (a dependency of the
# authors' build, normally the system libcjson) is compiled from its pinned
# upstream release, so no system package is needed.
#
# Environment:
#   CAPAGENT_SRC     existing checkout to use (otherwise cloned into OUT_DIR/src)
#   CAPAGENT_COMMIT  pinned commit (default below); the build fails on mismatch
#   CJSON_SRC        existing cJSON checkout (otherwise cloned, tag CJSON_TAG)
#   NODE_INCLUDE     directory containing node_api.h (default: from `node`)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(mkdir -p "${1:?usage: build.sh OUT_DIR}" && cd "$1" && pwd)
COMMIT=${CAPAGENT_COMMIT:-b335d83cfb7e5ad069062d13386f9fa710cd31d6}
CJSON_TAG=${CJSON_TAG:-v1.7.17}
CJSON_COMMIT=${CJSON_COMMIT:-87d8f0961a01bf09bef98ff89bae9fdec42181ee}
SRC=${CAPAGENT_SRC:-$OUT/src}
CJ=${CJSON_SRC:-$OUT/cjson}
if [ ! -d "$SRC/.git" ]; then
  GIT_LFS_SKIP_SMUDGE=1 git clone -q https://github.com/Yan-ice/CapAgent "$SRC"
fi
git -C "$SRC" checkout -q "$COMMIT"
[ "$(git -C "$SRC" rev-parse HEAD)" = "$COMMIT" ] || { echo "CapAgent commit mismatch" >&2; exit 2; }
# Original sources: refuse to build from a modified tree.
[ -z "$(git -C "$SRC" status --porcelain --untracked-files=no --ignore-submodules=all)" ] || { echo "CapAgent tree modified" >&2; exit 2; }
# The declared patches are applied to an exported copy of the pinned commit
# (the checkout stays pristine); they must apply exactly, without fuzz.
PATCH_IDS=(delemas-resource-size-v1 delemas-pool-init-v1)
PATCH_RECORD=
LIB="$OUT/lib"
rm -rf "$LIB" && mkdir -p "$LIB"
git -C "$SRC" archive "$COMMIT" core include | tar -x -C "$LIB"
git -C "$LIB" init -q
for id in "${PATCH_IDS[@]}"; do
  (cd "$LIB" && git apply --whitespace=nowarn -p1 "$HERE/patches/$id.patch") || { echo "CapAgent patch $id does not apply to $COMMIT" >&2; exit 2; }
  PATCH_RECORD="${PATCH_RECORD:+$PATCH_RECORD; }$id sha256:$(sha256sum "$HERE/patches/$id.patch" | cut -d' ' -f1)"
done
if [ ! -f "$CJ/cJSON.c" ]; then
  git clone -q --depth 1 --branch "$CJSON_TAG" https://github.com/DaveGamble/cJSON "$CJ"
fi
[ "$(git -C "$CJ" rev-parse HEAD)" = "$CJSON_COMMIT" ] || { echo "cJSON commit mismatch" >&2; exit 2; }
mkdir -p "$OUT/include/cjson" "$OUT/obj"
cp "$CJ/cJSON.h" "$OUT/include/cjson/cJSON.h"
NODE_INCLUDE=${NODE_INCLUDE:-$(dirname "$(dirname "$(readlink -f "$(command -v node)")")")/include/node}
[ -f "$NODE_INCLUDE/node_api.h" ] || { echo "node_api.h not found in $NODE_INCLUDE" >&2; exit 2; }
[ -f "$NODE_INCLUDE/openssl/evp.h" ] || { echo "Node OpenSSL headers not found in $NODE_INCLUDE" >&2; exit 2; }
# ONE OpenSSL per process: the library is compiled against the OpenSSL headers
# shipped with Node and resolves every OpenSSL symbol in the Node binary at
# load time (no -lcrypto). Linking the system libcrypto as well put two
# OpenSSL copies in the same process, with symbols split between them.
# -std=gnu11: what the authors' CMake build uses (C_STANDARD 11 with the
# default C extensions; see their compile_commands.json). Strict -std=c11 hides
# POSIX declarations such as strdup() (core/params.c): the implicit int return
# truncated the pointer to 32 bits and crashed when the heap was above 4 GiB.
# Implicit declarations and int/pointer conversions are fatal here.
CFLAGS="-std=gnu11 -O3 -DNDEBUG -O2 -Wall -fPIC -Werror=implicit-function-declaration -Werror=int-conversion -I $NODE_INCLUDE"
OBJS=()
rm -f "$OUT"/obj/*.o
for f in $(cd "$LIB/core" && find . -name '*.c' | sort) ; do
  o="$OUT/obj/core_$(echo "$f" | tr '/.' '__').o"
  gcc $CFLAGS -I "$LIB/include" -I "$OUT/include" -c "$LIB/core/$f" -o "$o"
  OBJS+=("$o")
done
gcc $CFLAGS -w -c "$CJ/cJSON.c" -o "$OUT/obj/cJSON.o"
OBJS+=("$OUT/obj/cJSON.o")
gcc -O2 -fPIC -shared -Wall -Wno-format-truncation \
  -Werror=implicit-function-declaration -Werror=int-conversion \
  -DCAPAGENT_COMMIT="\"$COMMIT\"" -DCAPAGENT_PATCH="\"$PATCH_RECORD\"" -DNODE_GYP_MODULE_NAME=capagent \
  -I "$NODE_INCLUDE" -I "$LIB/include" -I "$LIB/core" -I "$OUT/include" \
  -Wl,--unresolved-symbols=ignore-in-object-files \
  "$HERE/src/capagent_napi.c" "${OBJS[@]}" \
  -o "$OUT/capagent.node"
{ echo "capagent_commit=$COMMIT"; echo "capagent_patch=$PATCH_RECORD";
  echo "cjson=$CJSON_TAG $(git -C "$CJ" rev-parse HEAD 2>/dev/null || echo n/a)";
  echo "cflags=$CFLAGS"; gcc --version | head -1;
  echo "openssl=node $(node -p 'process.versions.openssl' 2>/dev/null || echo n/a) (symbols resolved in the Node binary)"; } > "$OUT/BUILD_INFO"
# Every OpenSSL symbol must resolve in Node at load time.
LD_BIND_NOW=1 node -e "require('$OUT/capagent.node').keyGenerate()" || { echo "binding does not load with Node OpenSSL" >&2; exit 2; }
echo "$OUT/capagent.node"
