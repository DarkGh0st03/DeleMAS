/*
 * capagent_napi.c — thin Node-API binding over the ORIGINAL CapAgent library.
 *
 * Classification: INTEGRATION ADAPTER (binding only). It calls exclusively the
 * public API of Yan-ice/CapAgent (include/capability.h, include/crypto/keypair.h)
 * compiled from the pinned commit with the declared local patches
 * patches/delemas-resource-size-v1.patch (dimensional adaptation) and
 * patches/delemas-pool-init-v1.patch (its memory initialization); see build.sh
 * and README. It does not reimplement or alter derivation, HKDF, signatures, restriction
 * semantics or verification.
 *
 * The only logic outside the library are two OPTIONAL checks in verify(),
 * enabled together by `enforceConformance`: PROTOCOL-CONFORMANCE CORRECTIONS
 * for checks that the paper's Alg. 3 prescribes and cap_verify() does not make:
 *   line 2  the root node L_v[0] of the request is the reference root's D_0
 *           (`root_mismatch`; the library identifies the node by its signature);
 *   line 5  IsValid for every T_i, the leaf included (`leaf_expired`).
 * They run only when the caller requests them, can only turn an acceptance
 * into a rejection, are reported separately in the result, and the library
 * status is always returned unchanged in `library_status`.
 *
 * Exports:
 *   keyGenerate() -> External<EVP_PKEY>                (Ed25519, in memory)
 *   generate(key, spec, description) -> capJson         (root, Alg. "generate")
 *   derive(key, parent, spec) -> capJson                (Alg. 1)
 *   request(key|null, cap, paramsText) -> reqJson       (Alg. 2)
 *   verify(root, reqJson, paramsText, enforceConformance)
 *       -> {status, library_status, root_mismatch, leaf_expired, depth,  (Alg. 3)
 *           uid?, request_expires_at?, leaf_expires_at?,  (from the request already parsed)
 *           deserialize_ns, cap_verify_ns}   measurement: C deserialization; cap_verify() alone
 *   loadCapability(capJson) -> External<cap_t>         parsed, immutable capability handle
 *   releaseCapability(handle) -> undefined              frees the handle now (idempotent);
 *                                                       a released handle is rejected as invalid
 *   inspect(capOrReqJson, isRequest) -> {depth, expires_at[], sid, uid?, request_expires_at?}
 *   lastTimings() -> {operation, parse_ns, core_ns, serialize_ns}   measurement of the last call
 *   statusName(code) -> string
 *   capagentCommit, capagentPatch           pinned commit and declared patches ("id sha256:...; ...")
 *   conformanceChecks                        ["root-node", "leaf-validity"]: checks of enforceConformance
 *   limits                                   dimensional limits of the compiled library
 *
 * `parent`, `cap` and `root` are either capability JSON (as produced by the
 * library) or a handle returned by loadCapability(). A handle only avoids
 * parsing the same capability again: the library functions receive the same
 * cap_t either way, and none of them modifies it (derive deep-copies the
 * parent chain into the child, request deep-copies the chain into the
 * request, cap_verify takes a const reference). Handles and keys carry
 * distinct Node-API type tags, so one is never accepted in place of the other.
 *
 * spec = {"expires_at": <unix seconds, 0 = never>, "flags": ["derivable","verifyable",...],
 *         "restrictions": [{"key": 1..255, "mode": "lock|bitmap|prefix|whitelist|blacklist", "value": "..."}]}
 */
#define _POSIX_C_SOURCE 200809L
#define NAPI_VERSION 8
#include <node_api.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <cjson/cJSON.h>
#include "capability.h"
#include "crypto/keypair.h"

#define MAX_JSON (4u * 1024u * 1024u)
/* Spec of one capability: the restriction values of one node plus JSON framing. */
#define MAX_SPEC (CAP_INFO_VALUE_POOL_LEN + 64u * 1024u)

/* Node-API type tags: an External is accepted only as what it was created as. */
static const napi_type_tag KEY_TAG = {0x6361706167656e74ULL, 0x6b65792d65643235ULL};
static const napi_type_tag CAP_TAG = {0x6361706167656e74ULL, 0x6361702d68616e64ULL};

/* Measurement only (read with lastTimings()): native time of the last call,
 * split into input parsing, the library operation and output serialization. */
static struct { const char *op; int64_t parse_ns, core_ns, serialize_ns; } last_t = {"none", 0, 0, 0};
static int64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000000LL + t.tv_nsec;
}
static void timing_reset(const char *op) { last_t.op = op; last_t.parse_ns = last_t.core_ns = last_t.serialize_ns = 0; }

/* ------------------------------------------------------------------ helpers */

static napi_value throw_err(napi_env env, const char *msg) {
    napi_throw_error(env, NULL, msg);
    return NULL;
}

/* Reads a JS string argument into a malloc'd buffer (caller frees). */
static char *get_string(napi_env env, napi_value v, size_t max) {
    size_t len = 0;
    if (napi_get_value_string_utf8(env, v, NULL, 0, &len) != napi_ok || len > max) return NULL;
    char *buf = malloc(len + 1);
    if (!buf) return NULL;
    if (napi_get_value_string_utf8(env, v, buf, len + 1, &len) != napi_ok) { free(buf); return NULL; }
    return buf;
}

static void key_finalize(napi_env env, void *data, void *hint) {
    (void)env; (void)hint;
    if (data) EVP_PKEY_free((EVP_PKEY *)data);
}

static EVP_PKEY *get_key(napi_env env, napi_value v) {
    napi_valuetype t;
    if (napi_typeof(env, v, &t) != napi_ok || t != napi_external) return NULL;
    bool tagged = false;
    if (napi_check_object_type_tag(env, v, &KEY_TAG, &tagged) != napi_ok || !tagged) return NULL;
    void *data = NULL;
    if (napi_get_value_external(env, v, &data) != napi_ok) return NULL;
    return (EVP_PKEY *)data;
}

/* Frees the cap_info chain of a cap_t that is not itself heap-owned by the library
 * (cap_free() would also free(cap)). Same pattern as sdk/cap_command_line_tool. */
static void cap_release(cap_t *c) {
    list_node_t *cur = &c->cap_info_chain;
    while (cur) {
        list_node_t *next = cur->next;
        if (cur->data) free(cur->data);
        if (cur != &c->cap_info_chain) free(cur);
        cur = next;
    }
    memset(c, 0, sizeof *c);
}

static void req_release(cap_verify_t *r) {
    list_node_t *cur = &r->cap_info_chain;
    while (cur) {
        list_node_t *next = cur->next;
        if (cur->data) free(cur->data);
        if (cur != &r->cap_info_chain) free(cur);
        cur = next;
    }
    memset(r, 0, sizeof *r);
}

/* Capability handle (loadCapability): owns one parsed cap_t until it is
 * released explicitly (releaseCapability) or by the finalizer, whichever comes
 * first. The native size is reported to V8 (napi_adjust_external_memory) so
 * that the garbage collector accounts for it (defect D-1, 14/12/2026: without
 * it, handles of ~60-200 KB each were freed only when unrelated JavaScript
 * allocation triggered a collection). */
typedef struct { cap_t *cap; } cap_handle_t;

static void cap_handle_free(napi_env env, cap_handle_t *h) {
    if (h && h->cap) {
        cap_release(h->cap); free(h->cap); h->cap = NULL;
        int64_t adjusted;
        if (env) napi_adjust_external_memory(env, -(int64_t)sizeof(cap_t), &adjusted);
    }
}

static void cap_finalize(napi_env env, void *data, void *hint) {
    (void)hint;
    cap_handle_t *h = (cap_handle_t *)data;
    cap_handle_free(env, h);
    free(h);
}

/* Resolves a capability argument: a handle (borrowed, *owned = 0) or capability
 * JSON parsed into `tmp` (*owned = 1, the caller releases it). -1 if invalid. */
static int cap_arg(napi_env env, napi_value v, cap_t *tmp, cap_t **out, int *owned) {
    napi_valuetype t;
    *out = NULL; *owned = 0;
    if (napi_typeof(env, v, &t) != napi_ok) return -1;
    if (t == napi_external) {
        bool tagged = false;
        void *data = NULL;
        if (napi_check_object_type_tag(env, v, &CAP_TAG, &tagged) != napi_ok || !tagged) return -1;
        if (napi_get_value_external(env, v, &data) != napi_ok || !data) return -1;
        cap_handle_t *h = (cap_handle_t *)data;
        if (!h->cap) return -1; /* released handle: fail closed */
        *out = h->cap;
        return 0;
    }
    if (t != napi_string) return -1;
    char *json = get_string(env, v, MAX_JSON);
    if (!json) return -1;
    memset(tmp, 0, sizeof *tmp);
    int rc = cap_from_json_buffer(tmp, json);
    free(json);
    if (rc != 0) return -1;
    *out = tmp; *owned = 1;
    return 0;
}

static int mode_of(const char *s) {
    if (!strcmp(s, "lock")) return CAP_LIMIT_MODE_LOCK;
    if (!strcmp(s, "bitmap")) return CAP_LIMIT_MODE_BITMAP;
    if (!strcmp(s, "prefix")) return CAP_LIMIT_MODE_PREFIX;
    if (!strcmp(s, "whitelist")) return CAP_LIMIT_MODE_WHITELIST;
    if (!strcmp(s, "blacklist")) return CAP_LIMIT_MODE_BLACKLIST;
    return -1;
}

/* Builds a cap_info_t from the JSON spec (heap; everything but the unused part of the value pool is initialized). Returns NULL on invalid spec. */
static cap_info_t *info_from_spec(const char *spec_json) {
    cJSON *spec = cJSON_Parse(spec_json);
    if (!spec || !cJSON_IsObject(spec)) { cJSON_Delete(spec); return NULL; }
    /* The value pool is written only where used (cap_info_value_alloc). */
    cap_info_t *info = malloc(sizeof(cap_info_t));
    if (!info) { cJSON_Delete(spec); return NULL; }
    memset(info, 0, offsetof(cap_info_t, value_pool));
    cJSON *exp = cJSON_GetObjectItemCaseSensitive(spec, "expires_at");
    cJSON *flags = cJSON_GetObjectItemCaseSensitive(spec, "flags");
    cJSON *rs = cJSON_GetObjectItemCaseSensitive(spec, "restrictions");
    if (!cJSON_IsNumber(exp) || exp->valuedouble < 0 || !cJSON_IsArray(flags) || !cJSON_IsArray(rs)) goto bad;
    info->expires_at = (time_t)exp->valuedouble;
    unsigned f = 0;
    cJSON *it;
    cJSON_ArrayForEach(it, flags) {
        if (!cJSON_IsString(it)) goto bad;
        if (!strcmp(it->valuestring, "derivable")) f |= CAP_FLAG_DERIVABLE;
        else if (!strcmp(it->valuestring, "verifyable")) f |= CAP_FLAG_VERIFYABLE;
        else if (!strcmp(it->valuestring, "gateway")) f |= CAP_FLAG_GATEWAY;
        else goto bad; /* "onetime" is defined but not used by the public library */
    }
    info->flags = (cap_flag_t)f;
    if (cJSON_GetArraySize(rs) > CAP_MAX_RESTRICTS) goto bad;
    cJSON_ArrayForEach(it, rs) {
        cJSON *k = cJSON_GetObjectItemCaseSensitive(it, "key");
        cJSON *m = cJSON_GetObjectItemCaseSensitive(it, "mode");
        cJSON *v = cJSON_GetObjectItemCaseSensitive(it, "value");
        if (!cJSON_IsNumber(k) || k->valueint < 1 || k->valueint > 255 ||
            !cJSON_IsString(m) || !cJSON_IsString(v)) goto bad;
        int mode = mode_of(m->valuestring);
        size_t vl = strlen(v->valuestring);
        if (mode < 0 || vl > CAP_RESTRICT_VALUE_MAX_LEN) goto bad;
        uint8_t *val = vl > 0 ? cap_info_value_alloc(info, vl) : NULL;
        if (vl > 0 && !val) goto bad; /* the values of one node exceed CAP_INFO_VALUE_POOL_LEN */
        cap_restrict_t *r = &info->restricts[info->restrict_count++];
        r->key = (uint8_t)k->valueint;
        r->mode = (uint8_t)mode;
        r->value_len = (uint32_t)vl;
        r->value = val;
        if (vl > 0) memcpy(val, v->valuestring, vl);
    }
    cJSON_Delete(spec);
    return info;
bad:
    cJSON_Delete(spec);
    free(info);
    return NULL;
}

static napi_value make_string(napi_env env, const char *s) {
    napi_value out;
    if (napi_create_string_utf8(env, s, NAPI_AUTO_LENGTH, &out) != napi_ok) return NULL;
    return out;
}

static napi_value make_int(napi_env env, int64_t v) {
    napi_value out;
    napi_create_int64(env, v, &out);
    return out;
}

static napi_value cap_to_js(napi_env env, cap_t *cap) {
    char *json = NULL;
    if (cap_to_json_malloc(cap, &json) < 0 || !json) return throw_err(env, "capagent: serialization failed");
    napi_value out = make_string(env, json);
    free(json);
    return out;
}

/* ------------------------------------------------------------------ exports */

static napi_value js_key_generate(napi_env env, napi_callback_info info) {
    (void)info;
    EVP_PKEY *pk = NULL;
    if (generate_keypair(&pk) != 0 || !pk) return throw_err(env, "capagent: key generation failed");
    napi_value ext;
    if (napi_create_external(env, pk, key_finalize, NULL, &ext) != napi_ok) {
        EVP_PKEY_free(pk);
        return throw_err(env, "capagent: key handle failed");
    }
    if (napi_type_tag_object(env, ext, &KEY_TAG) != napi_ok) return throw_err(env, "capagent: key handle failed");
    return ext;
}

static napi_value js_generate(napi_env env, napi_callback_info cbinfo) {
    size_t argc = 3; napi_value argv[3];
    napi_get_cb_info(env, cbinfo, &argc, argv, NULL, NULL);
    if (argc != 3) return throw_err(env, "capagent.generate(key, spec, description)");
    timing_reset("generate");
    int64_t t0 = now_ns();
    EVP_PKEY *pk = get_key(env, argv[0]);
    char *spec = get_string(env, argv[1], MAX_SPEC);
    char *desc = get_string(env, argv[2], CAP_DESC_MAX_LEN - 1);
    cap_info_t *ci = spec ? info_from_spec(spec) : NULL;
    napi_value out = NULL;
    if (!pk || !ci || !desc) { out = throw_err(env, "capagent: invalid generate arguments"); goto done; }
    cap_t cap; memset(&cap, 0, sizeof cap);
    int64_t t1 = now_ns();
    cap_status_t s = cap_generate_with_pkey(pk, &cap, ci, desc, NULL);
    int64_t t2 = now_ns();
    if (s != CAP_SUCCESS) { char m[64]; snprintf(m, sizeof m, "capagent: generate status %d", (int)s); out = throw_err(env, m); goto done; }
    out = cap_to_js(env, &cap);
    last_t.parse_ns = t1 - t0; last_t.core_ns = t2 - t1; last_t.serialize_ns = now_ns() - t2;
    cap_release(&cap);
done:
    free(spec); free(desc); free(ci);
    return out;
}

static napi_value js_derive(napi_env env, napi_callback_info cbinfo) {
    size_t argc = 3; napi_value argv[3];
    napi_get_cb_info(env, cbinfo, &argc, argv, NULL, NULL);
    if (argc != 3) return throw_err(env, "capagent.derive(key, parent, spec)");
    timing_reset("derive");
    int64_t t0 = now_ns();
    EVP_PKEY *pk = get_key(env, argv[0]);
    char *spec = get_string(env, argv[2], MAX_SPEC);
    cap_info_t *ci = spec ? info_from_spec(spec) : NULL;
    napi_value out = NULL;
    cap_t tmp, *parent = NULL;
    int owned = 0;
    cap_t child; memset(&child, 0, sizeof child);
    if (!pk || !ci) { out = throw_err(env, "capagent: invalid derive arguments"); goto done; }
    if (cap_arg(env, argv[1], &tmp, &parent, &owned) != 0) { out = throw_err(env, "capagent: invalid parent capability"); goto done; }
    int64_t t1 = now_ns();
    cap_status_t s = cap_derive_with_pkey(pk, parent, &child, ci);
    int64_t t2 = now_ns();
    if (s != CAP_SUCCESS) { char m[64]; snprintf(m, sizeof m, "capagent: derive status %d", (int)s); out = throw_err(env, m); goto done; }
    out = cap_to_js(env, &child);
    last_t.parse_ns = t1 - t0; last_t.core_ns = t2 - t1; last_t.serialize_ns = now_ns() - t2;
    /* The derived child shares no memory with `parent` (deep copy, see capability.c). */
    cap_release(&child);
done:
    if (owned) cap_release(parent);
    free(spec); free(ci);
    return out;
}

static napi_value js_request(napi_env env, napi_callback_info cbinfo) {
    size_t argc = 3; napi_value argv[3];
    napi_get_cb_info(env, cbinfo, &argc, argv, NULL, NULL);
    if (argc != 3) return throw_err(env, "capagent.request(key|null, cap, paramsText)");
    timing_reset("request");
    int64_t t0 = now_ns();
    napi_valuetype t; napi_typeof(env, argv[0], &t);
    EVP_PKEY *pk = (t == napi_null) ? NULL : get_key(env, argv[0]);
    char *params_txt = get_string(env, argv[2], CAP_PARAMS_SERIALIZED_MAX_LEN);
    napi_value out = NULL;
    cap_t tmp, *cap = NULL;
    int owned = 0;
    cap_verify_t req; memset(&req, 0, sizeof req);
    cap_params_t *params = malloc(sizeof(cap_params_t)); /* initialized by cap_params_parse_text() */
    int req_made = 0;
    if ((t != napi_null && !pk) || !params_txt || !params) { out = throw_err(env, "capagent: invalid request arguments"); goto done; }
    if (cap_arg(env, argv[1], &tmp, &cap, &owned) != 0) { out = throw_err(env, "capagent: invalid capability"); goto done; }
    if (cap_params_parse_text(params_txt, NULL, params) != 0) { out = throw_err(env, "capagent: invalid params"); goto done; }
    int64_t t1 = now_ns();
    cap_status_t s = cap_request_with_pkey(pk, cap, &req, params);
    int64_t t2 = now_ns();
    if (s != CAP_SUCCESS) { char m[64]; snprintf(m, sizeof m, "capagent: request status %d", (int)s); out = throw_err(env, m); goto done; }
    req_made = 1;
    char *json = NULL;
    if (cap_request_to_json_malloc(&req, &json) < 0 || !json) { out = throw_err(env, "capagent: request serialization failed"); goto done; }
    out = make_string(env, json);
    free(json);
    last_t.parse_ns = t1 - t0; last_t.core_ns = t2 - t1; last_t.serialize_ns = now_ns() - t2;
done:
    if (req_made) req_release(&req);
    if (owned) cap_release(cap);
    free(params_txt); free(params);
    return out;
}

static int chain_depth(const list_node_t *n) {
    int d = 0;
    while (n) { d++; n = n->next; }
    return d;
}

static void hex(const uint8_t *b, size_t n, char *out);

/* Alg. 3, line 2: the chain of the request ends with the reference root's own
 * node. The whole node is compared in its wire form (signature, id, expiry,
 * flags and every restriction), and it must be the node that cap_verify()
 * matched, i.e. the first one that carries the reference signature.
 * Returns 1 only if both hold; any anomaly counts as a mismatch. */
static int root_node_matches(const cap_t *root, const cap_verify_t *req) {
    const cap_info_t *ref = node_to_cap_info(&root->cap_info_chain);
    const list_node_t *n = &req->cap_info_chain;
    if (!ref) return 0;
    for (; n; n = n->next) {
        const cap_info_t *i = node_to_cap_info(n);
        if (!i) return 0;
        if (memcmp(i->signature, ref->signature, SIGNATURE_LEN) == 0) break;
    }
    if (!n || n->next) return 0;
    const cap_info_t *got = node_to_cap_info(n);
    size_t len = cap_info_wire_len(ref);
    if (cap_info_wire_len(got) != len) return 0;
    uint8_t *buf = malloc(2 * len);
    if (!buf) return 0;
    int same = cap_info_to_buffer(ref, buf, len) == (int)len &&
               cap_info_to_buffer(got, buf + len, len) == (int)len &&
               memcmp(buf, buf + len, len) == 0;
    free(buf);
    return same;
}

static napi_value js_verify(napi_env env, napi_callback_info cbinfo) {
    size_t argc = 4; napi_value argv[4];
    napi_get_cb_info(env, cbinfo, &argc, argv, NULL, NULL);
    if (argc != 4) return throw_err(env, "capagent.verify(root, reqJson, paramsText, enforceConformance)");
    timing_reset("verify");
    struct timespec t0, t1, t2;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    t1 = t0; t2 = t0;
    char *req_json = get_string(env, argv[1], MAX_JSON);
    char *params_txt = get_string(env, argv[2], CAP_PARAMS_SERIALIZED_MAX_LEN);
    bool enforce = false;
    napi_get_value_bool(env, argv[3], &enforce);
    napi_value out = NULL;
    cap_t tmp, *root = NULL;
    int root_owned = 0;
    cap_verify_t req; memset(&req, 0, sizeof req);
    cap_params_t *params = malloc(sizeof(cap_params_t)); /* initialized by cap_params_parse_text() */
    int req_loaded = 0;
    int status;
    if (!req_json || !params_txt || !params) { out = throw_err(env, "capagent: invalid verify arguments"); goto done; }
    if (cap_arg(env, argv[0], &tmp, &root, &root_owned) != 0) { out = throw_err(env, "capagent: invalid root capability"); goto done; }
    /* Malformed or oversized input is reported as a rejection, never as success. */
    if (cap_request_from_json_buffer(&req, req_json) != 0) { status = CAP_ERROR_INVALID_PARAMETER; goto result; }
    req_loaded = 1;
    if (cap_params_parse_text(params_txt, NULL, params) != 0) { status = CAP_ERROR_INVALID_PARAMETER; goto result; }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    status = (int)cap_verify(root, &req, params, NULL, NULL, NULL);
    clock_gettime(CLOCK_MONOTONIC, &t2);
result: ;
    int library_status = status;
    int leaf_expired = 0;
    int depth = req_loaded ? chain_depth(&req.cap_info_chain) : 0;
    const cap_info_t *leaf = req_loaded ? node_to_cap_info(&req.cap_info_chain) : NULL;
    if (req_loaded) leaf_expired = leaf ? !cap_info_is_valid(leaf, NULL) : 1;
    int root_mismatch = req_loaded ? !root_node_matches(root, &req) : 1;
    /* Protocol-conformance corrections (opt-in, reported separately). */
    if (enforce && status == CAP_SUCCESS && root_mismatch) status = CAP_ERROR_CHAIN_INCOMPLETE;
    if (enforce && status == CAP_SUCCESS && leaf_expired) status = CAP_ERROR_EXPIRED;
    napi_create_object(env, &out);
    napi_set_named_property(env, out, "status", make_int(env, status));
    napi_set_named_property(env, out, "library_status", make_int(env, library_status));
    napi_value b; napi_get_boolean(env, leaf_expired != 0, &b);
    napi_set_named_property(env, out, "leaf_expired", b);
    napi_get_boolean(env, root_mismatch != 0, &b);
    napi_set_named_property(env, out, "root_mismatch", b);
    napi_set_named_property(env, out, "depth", make_int(env, depth));
    if (req_loaded) {
        /* Public fields of the request already parsed above (no second parse). */
        char buf[2 * CAP_VERIFY_UID_LEN + 1];
        hex(req.cap_verify_info.uid, CAP_VERIFY_UID_LEN, buf);
        napi_set_named_property(env, out, "uid", make_string(env, buf));
        napi_set_named_property(env, out, "request_expires_at", make_int(env, (int64_t)req.cap_verify_info.expires_at));
        napi_set_named_property(env, out, "leaf_expires_at", make_int(env, leaf ? (int64_t)leaf->expires_at : -1));
    }
    /* Measurement only: deserialization of root (when given as JSON), request
     * and parameters in C, and the original cap_verify() alone (0 when it was
     * not reached). */
#define NS(a, b) ((int64_t)((b).tv_sec - (a).tv_sec) * 1000000000LL + ((b).tv_nsec - (a).tv_nsec))
    napi_set_named_property(env, out, "deserialize_ns", make_int(env, NS(t0, t1)));
    napi_set_named_property(env, out, "cap_verify_ns", make_int(env, NS(t1, t2)));
    last_t.parse_ns = NS(t0, t1); last_t.core_ns = NS(t1, t2);
#undef NS
done:
    if (req_loaded) req_release(&req);
    if (root_owned) cap_release(root);
    free(req_json); free(params_txt); free(params);
    return out;
}

/* Parses a capability once into an immutable handle (see the header). */
static napi_value js_load_capability(napi_env env, napi_callback_info cbinfo) {
    size_t argc = 1; napi_value argv[1];
    napi_get_cb_info(env, cbinfo, &argc, argv, NULL, NULL);
    if (argc != 1) return throw_err(env, "capagent.loadCapability(capJson)");
    timing_reset("loadCapability");
    int64_t t0 = now_ns();
    napi_valuetype t;
    if (napi_typeof(env, argv[0], &t) != napi_ok || t != napi_string) return throw_err(env, "capagent: invalid capability");
    cap_t *c = calloc(1, sizeof(cap_t));
    cap_handle_t *h = calloc(1, sizeof(cap_handle_t));
    if (!c || !h) { free(c); free(h); return throw_err(env, "capagent: out of memory"); }
    cap_t *parsed = NULL; int owned = 0;
    if (cap_arg(env, argv[0], c, &parsed, &owned) != 0) { free(c); free(h); return throw_err(env, "capagent: invalid capability"); }
    h->cap = c;
    napi_value ext;
    if (napi_create_external(env, h, cap_finalize, NULL, &ext) != napi_ok) {
        cap_release(c); free(c); free(h);
        return throw_err(env, "capagent: capability handle failed");
    }
    int64_t adjusted;
    napi_adjust_external_memory(env, (int64_t)sizeof(cap_t), &adjusted);
    if (napi_type_tag_object(env, ext, &CAP_TAG) != napi_ok) return throw_err(env, "capagent: capability handle failed");
    last_t.parse_ns = now_ns() - t0;
    return ext;
}

/* Frees a capability handle immediately (idempotent). Later use of the handle
 * is rejected as an invalid capability; the finalizer frees only the holder. */
static napi_value js_release_capability(napi_env env, napi_callback_info cbinfo) {
    size_t argc = 1; napi_value argv[1];
    napi_get_cb_info(env, cbinfo, &argc, argv, NULL, NULL);
    napi_valuetype t; bool tagged = false; void *data = NULL;
    if (argc != 1 || napi_typeof(env, argv[0], &t) != napi_ok || t != napi_external ||
        napi_check_object_type_tag(env, argv[0], &CAP_TAG, &tagged) != napi_ok || !tagged ||
        napi_get_value_external(env, argv[0], &data) != napi_ok || !data)
        return throw_err(env, "capagent.releaseCapability(handle)");
    cap_handle_free(env, (cap_handle_t *)data);
    napi_value undef; napi_get_undefined(env, &undef);
    return undef;
}

static napi_value js_last_timings(napi_env env, napi_callback_info cbinfo) {
    (void)cbinfo;
    napi_value out; napi_create_object(env, &out);
    napi_set_named_property(env, out, "operation", make_string(env, last_t.op));
    napi_set_named_property(env, out, "parse_ns", make_int(env, last_t.parse_ns));
    napi_set_named_property(env, out, "core_ns", make_int(env, last_t.core_ns));
    napi_set_named_property(env, out, "serialize_ns", make_int(env, last_t.serialize_ns));
    return out;
}

static void hex(const uint8_t *b, size_t n, char *out) {
    static const char h[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2 * i] = h[b[i] >> 4]; out[2 * i + 1] = h[b[i] & 15]; }
    out[2 * n] = 0;
}

/* Public structure of a capability or request (no keys). */
static napi_value js_inspect(napi_env env, napi_callback_info cbinfo) {
    size_t argc = 2; napi_value argv[2];
    napi_get_cb_info(env, cbinfo, &argc, argv, NULL, NULL);
    if (argc != 2) return throw_err(env, "capagent.inspect(json, isRequest)");
    char *json = get_string(env, argv[0], MAX_JSON);
    bool is_req = false; napi_get_value_bool(env, argv[1], &is_req);
    if (!json) return throw_err(env, "capagent: invalid inspect arguments");
    napi_value out; napi_create_object(env, &out);
    const list_node_t *chain = NULL;
    cap_t cap; memset(&cap, 0, sizeof cap);
    cap_verify_t req; memset(&req, 0, sizeof req);
    char buf[2 * CAP_UID_LEN + 1];
    if (is_req) {
        if (cap_request_from_json_buffer(&req, json) != 0) { free(json); return throw_err(env, "capagent: invalid request"); }
        chain = &req.cap_info_chain;
        hex(req.cap_verify_info.uid, CAP_VERIFY_UID_LEN, buf);
        napi_set_named_property(env, out, "uid", make_string(env, buf));
        napi_set_named_property(env, out, "request_expires_at", make_int(env, (int64_t)req.cap_verify_info.expires_at));
    } else {
        if (cap_from_json_buffer(&cap, json) != 0) { free(json); return throw_err(env, "capagent: invalid capability"); }
        chain = &cap.cap_info_chain;
        hex(cap.sid, CAP_UID_LEN, buf);
        napi_set_named_property(env, out, "sid", make_string(env, buf));
    }
    napi_value exps; napi_create_array(env, &exps);
    uint32_t i = 0;
    for (const list_node_t *n = chain; n; n = n->next) {
        const cap_info_t *ci = node_to_cap_info(n);
        napi_set_element(env, exps, i++, make_int(env, ci ? (int64_t)ci->expires_at : -1));
    }
    napi_set_named_property(env, out, "expires_at", exps); /* leaf first */
    napi_set_named_property(env, out, "depth", make_int(env, (int64_t)i));
    if (is_req) req_release(&req); else cap_release(&cap);
    free(json);
    return out;
}

static napi_value js_status_name(napi_env env, napi_callback_info cbinfo) {
    size_t argc = 1; napi_value argv[1];
    napi_get_cb_info(env, cbinfo, &argc, argv, NULL, NULL);
    int32_t code = -1;
    if (argc == 1) napi_get_value_int32(env, argv[0], &code);
    const char *name;
    switch (code) {
        case CAP_SUCCESS: name = "success"; break;
        case CAP_ERROR_EXPIRED: name = "expired"; break;
        case CAP_ERROR_PERMISSION_INVALID: name = "permission_invalid"; break;
        case CAP_ERROR_INVALID_PARAMETER: name = "invalid_parameter"; break;
        case CAP_ERROR_NOT_DERIVABLE: name = "not_derivable"; break;
        case CAP_ERROR_CHAIN_INCOMPLETE: name = "chain_incomplete"; break;
        default: name = "rejected"; break;
    }
    return make_string(env, name);
}

#define EXPORT(name, fn) do { napi_value f; napi_create_function(env, name, NAPI_AUTO_LENGTH, fn, NULL, &f); \
    napi_set_named_property(env, exports, name, f); } while (0)

static napi_value init(napi_env env, napi_value exports) {
    EXPORT("keyGenerate", js_key_generate);
    EXPORT("generate", js_generate);
    EXPORT("derive", js_derive);
    EXPORT("request", js_request);
    EXPORT("verify", js_verify);
    EXPORT("inspect", js_inspect);
    EXPORT("loadCapability", js_load_capability);
    EXPORT("releaseCapability", js_release_capability);
    EXPORT("lastTimings", js_last_timings);
    EXPORT("statusName", js_status_name);
    napi_value v = make_string(env, CAPAGENT_COMMIT);
    napi_set_named_property(env, exports, "capagentCommit", v);
    napi_set_named_property(env, exports, "capagentPatch", make_string(env, CAPAGENT_PATCH));
    napi_value checks; napi_create_array_with_length(env, 2, &checks);
    napi_set_element(env, checks, 0, make_string(env, "root-node"));
    napi_set_element(env, checks, 1, make_string(env, "leaf-validity"));
    napi_object_freeze(env, checks);
    napi_set_named_property(env, exports, "conformanceChecks", checks);
    napi_value limits; napi_create_object(env, &limits);
    napi_set_named_property(env, limits, "restrictValueMax", make_int(env, CAP_RESTRICT_VALUE_MAX_LEN));
    napi_set_named_property(env, limits, "infoValuePool", make_int(env, CAP_INFO_VALUE_POOL_LEN));
    napi_set_named_property(env, limits, "paramValueMax", make_int(env, CAP_PARAM_VALUE_MAX_LEN));
    napi_set_named_property(env, limits, "paramsSerializedMax", make_int(env, CAP_PARAMS_SERIALIZED_MAX_LEN));
    napi_set_named_property(env, limits, "maxRestricts", make_int(env, CAP_MAX_RESTRICTS));
    napi_set_named_property(env, limits, "specMax", make_int(env, MAX_SPEC));
    napi_set_named_property(env, limits, "jsonMax", make_int(env, MAX_JSON));
    napi_object_freeze(env, limits);
    napi_set_named_property(env, exports, "limits", limits);
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init)
