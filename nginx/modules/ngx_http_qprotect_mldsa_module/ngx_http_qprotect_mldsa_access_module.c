#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#define QP_BODY_MAX 16384
#define QP_PUBLIC_KEY_LEN 1952
#define QP_SIGNATURE_LEN 3309

typedef struct {
    ngx_http_request_t *request;
    size_t body_len;
    u_char body[QP_BODY_MAX];
    unsigned char public_key[QP_PUBLIC_KEY_LEN + 3];
    unsigned char signature[QP_SIGNATURE_LEN + 3];
    ngx_uint_t valid;
    ngx_uint_t failed;
    ngx_uint_t done;
} ngx_http_qp_mldsa_ctx_t;

static ngx_int_t ngx_http_qp_mldsa_postconfiguration(ngx_conf_t *cf);
static ngx_int_t ngx_http_qp_mldsa_preconfiguration(ngx_conf_t *cf);
static ngx_int_t ngx_http_qp_mldsa_access_handler(ngx_http_request_t *r);
static ngx_table_elt_t *ngx_http_qp_mldsa_find_header(ngx_http_request_t *r,
    const char *name, size_t name_len, ngx_uint_t *duplicates);
static void ngx_http_qp_mldsa_thread(void *data, ngx_log_t *log);
static void ngx_http_qp_mldsa_thread_done(ngx_event_t *event);
static ngx_int_t ngx_http_qp_mldsa_verify(ngx_http_qp_mldsa_ctx_t *ctx);
static ngx_int_t ngx_http_qp_mldsa_decode(const u_char *src, size_t src_len,
    unsigned char *dst, size_t expected_len);
static void ngx_http_qp_mldsa_set_result(ngx_http_request_t *r, const char *value);

static ngx_str_t ngx_http_qp_mldsa_pool_name = ngx_string("qprotect_mldsa_verify");
static ngx_str_t ngx_http_qp_mldsa_decision_name = ngx_string("qprotect_session_decision");
static ngx_str_t ngx_http_qp_mldsa_result_name = ngx_string("qprotect_mldsa_result");
static ngx_uint_t ngx_http_qp_mldsa_result_index = NGX_CONF_UNSET_UINT;

static ngx_http_module_t ngx_http_qp_mldsa_module_ctx = {
    ngx_http_qp_mldsa_preconfiguration,
    ngx_http_qp_mldsa_postconfiguration,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

static ngx_int_t
ngx_http_qp_mldsa_preconfiguration(ngx_conf_t *cf)
{
    ngx_http_variable_t *variable;

    variable = ngx_http_add_variable(cf, &ngx_http_qp_mldsa_result_name,
                                     NGX_HTTP_VAR_CHANGEABLE | NGX_HTTP_VAR_NOCACHEABLE);
    return variable == NULL ? NGX_ERROR : NGX_OK;
}

ngx_module_t ngx_http_qprotect_mldsa_module = {
    NGX_MODULE_V1,
    &ngx_http_qp_mldsa_module_ctx,
    NULL,
    NGX_HTTP_MODULE,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NGX_MODULE_V1_PADDING
};

static ngx_int_t
ngx_http_qp_mldsa_postconfiguration(ngx_conf_t *cf)
{
    ngx_http_core_main_conf_t *cmcf;
    ngx_http_handler_pt *handler;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    ngx_http_qp_mldsa_result_index = ngx_http_get_variable_index(
        cf, &ngx_http_qp_mldsa_result_name);
    if (ngx_http_qp_mldsa_result_index == NGX_ERROR) return NGX_ERROR;
    handler = ngx_array_push(&cmcf->phases[NGX_HTTP_PRECONTENT_PHASE].handlers);
    if (handler == NULL) return NGX_ERROR;
    *handler = ngx_http_qp_mldsa_access_handler;
    return NGX_OK;
}

static void
ngx_http_qp_mldsa_set_result(ngx_http_request_t *r, const char *value)
{
    ngx_http_variable_value_t *variable;

    if (ngx_http_qp_mldsa_result_index == NGX_CONF_UNSET_UINT) return;
    variable = &r->variables[ngx_http_qp_mldsa_result_index];
    variable->data = (u_char *) value;
    variable->len = ngx_strlen(value);
    variable->valid = 1;
    variable->no_cacheable = 1;
    variable->not_found = 0;
    variable->escape = 0;
}

static ngx_int_t
ngx_http_qp_mldsa_access_handler(ngx_http_request_t *r)
{
    ngx_http_qp_mldsa_ctx_t *ctx;
    ngx_thread_pool_t *pool;
    ngx_thread_task_t *task;
    ngx_table_elt_t *public_key, *jws;
    ngx_http_variable_value_t *decision;
    ngx_uint_t public_duplicates, jws_duplicates;
    size_t len;

    /* JWKS is fetched only through an internal NGINX subrequest. The Lua
     * access phase marks it public, but the native pre-content handler can
     * otherwise see the parent request context and reject it before proxying.
     * The matching location is also guarded by NGINX's `internal` directive. */
    if (r->internal && r->uri.len == sizeof("/_qprotect_jwks") - 1
        && ngx_strncmp(r->uri.data, "/_qprotect_jwks",
                       sizeof("/_qprotect_jwks") - 1) == 0) {
        return NGX_DECLINED;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_qprotect_mldsa_module);
    if (ctx != NULL) {
        if (!ctx->done) return NGX_AGAIN;
        if (ctx->failed) {
            ngx_http_qp_mldsa_set_result(r, "backend_error");
            return NGX_HTTP_SERVICE_UNAVAILABLE;
        }
        ngx_http_qp_mldsa_set_result(r, ctx->valid ? "valid" : "invalid");
        return ctx->valid ? NGX_OK : NGX_HTTP_UNAUTHORIZED;
    }

    public_key = ngx_http_qp_mldsa_find_header(r, "X-QProtect-MLDSA-Public",
        sizeof("X-QProtect-MLDSA-Public") - 1, &public_duplicates);
    jws = ngx_http_qp_mldsa_find_header(r, "X-QProtect-MLDSA-Token",
        sizeof("X-QProtect-MLDSA-Token") - 1, &jws_duplicates);
    decision = ngx_http_get_variable(r, &ngx_http_qp_mldsa_decision_name,
        ngx_hash_key_lc(ngx_http_qp_mldsa_decision_name.data,
            ngx_http_qp_mldsa_decision_name.len));

    /* The NGINX variable is not client controlled. Lua must explicitly allow
     * a public route or confirm signature verification before content runs. */
    if (decision == NULL || decision->not_found) return NGX_HTTP_UNAUTHORIZED;
    if (decision->len == sizeof("public") - 1
        && ngx_strncmp(decision->data, "public", sizeof("public") - 1) == 0) {
        return (public_key == NULL && jws == NULL)
            ? NGX_DECLINED : NGX_HTTP_UNAUTHORIZED;
    }
    if (decision->len != sizeof("verified") - 1
        || ngx_strncmp(decision->data, "verified", sizeof("verified") - 1) != 0) {
        return NGX_HTTP_UNAUTHORIZED;
    }
    if (public_key == NULL || jws == NULL || public_duplicates || jws_duplicates) {
        return NGX_HTTP_UNAUTHORIZED;
    }
    if (public_key->value.len == 0 || jws->value.len == 0
        || jws->value.len > 10000
        || public_key->value.len + jws->value.len + 1 > QP_BODY_MAX) {
        return NGX_HTTP_UNAUTHORIZED;
    }

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_qp_mldsa_ctx_t));
    if (ctx == NULL) return NGX_HTTP_INTERNAL_SERVER_ERROR;
    ctx->request = r;
    len = public_key->value.len;
    ngx_memcpy(ctx->body, public_key->value.data, len);
    ctx->body[len++] = '\n';
    ngx_memcpy(ctx->body + len, jws->value.data, jws->value.len);
    ctx->body_len = len + jws->value.len;
    ngx_http_set_ctx(r, ctx, ngx_http_qprotect_mldsa_module);

    pool = ngx_thread_pool_get((ngx_cycle_t *) ngx_cycle,
                               &ngx_http_qp_mldsa_pool_name);
    if (pool == NULL) {
        ctx->failed = 1;
        ctx->done = 1;
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "ML-DSA verifier thread pool is unavailable");
        return NGX_HTTP_SERVICE_UNAVAILABLE;
    }
    task = ngx_thread_task_alloc(r->pool, sizeof(ngx_http_qp_mldsa_ctx_t *));
    if (task == NULL) {
        ctx->failed = 1;
        ctx->done = 1;
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    *(ngx_http_qp_mldsa_ctx_t **) task->ctx = ctx;
    task->handler = ngx_http_qp_mldsa_thread;
    task->event.handler = ngx_http_qp_mldsa_thread_done;
    task->event.data = ctx;
    task->event.log = r->connection->log;

    r->main->blocked++;
    r->aio = 1;
    if (ngx_thread_task_post(pool, task) != NGX_OK) {
        r->main->blocked--;
        r->aio = 0;
        ctx->failed = 1;
        ctx->done = 1;
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "ML-DSA verifier thread pool rejected a task");
        return NGX_HTTP_SERVICE_UNAVAILABLE;
    }
    return NGX_AGAIN;
}

static ngx_table_elt_t *
ngx_http_qp_mldsa_find_header(ngx_http_request_t *r,
    const char *name, size_t name_len, ngx_uint_t *duplicates)
{
    ngx_list_part_t *part;
    ngx_table_elt_t *header, *found;
    ngx_uint_t i;

    found = NULL;
    *duplicates = 0;
    part = &r->headers_in.headers.part;
    header = part->elts;
    for (i = 0; ; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) break;
            part = part->next;
            header = part->elts;
            i = 0;
        }
        if (header[i].hash == 0 || header[i].key.len != name_len
            || ngx_strncasecmp(header[i].key.data, (u_char *) name, name_len) != 0) {
            continue;
        }
        if (found != NULL) *duplicates = 1;
        found = &header[i];
    }
    return found;
}

static void
ngx_http_qp_mldsa_thread(void *data, ngx_log_t *log)
{
    ngx_http_qp_mldsa_ctx_t *ctx;

    ctx = *(ngx_http_qp_mldsa_ctx_t **) data;
    if (ngx_http_qp_mldsa_verify(ctx) != NGX_OK) {
        ctx->failed = 1;
        ngx_log_error(NGX_LOG_ERR, log, 0, "ML-DSA session verifier backend failed");
    }
    (void) log;
}

static void
ngx_http_qp_mldsa_thread_done(ngx_event_t *event)
{
    ngx_http_qp_mldsa_ctx_t *ctx;
    ngx_http_request_t *r;

    ctx = event->data;
    r = ctx->request;
    ctx->done = 1;
    r->main->blocked--;
    r->aio = 0;
    ngx_http_core_run_phases(r);
}

static ngx_int_t
ngx_http_qp_mldsa_verify(ngx_http_qp_mldsa_ctx_t *ctx)
{
    u_char *first, *second, *third;
    size_t key_len, signing_len, signature_len, token_len;
    EVP_PKEY_CTX *key_ctx = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *md_ctx = NULL;
    OSSL_PARAM params[2];
    ngx_int_t result = NGX_OK;

    first = ngx_strlchr(ctx->body, ctx->body + ctx->body_len, '\n');
    if (first == NULL) goto done;
    second = ngx_strlchr(first + 1, ctx->body + ctx->body_len, '\n');
    if (second != NULL) goto done;
    key_len = (size_t) (first - ctx->body);
    token_len = ctx->body_len - key_len - 1;
    if (token_len == 0 || token_len > 10000
        || ngx_http_qp_mldsa_decode(ctx->body, key_len,
               ctx->public_key, QP_PUBLIC_KEY_LEN) != NGX_OK) goto done;

    first++;
    second = ngx_strlchr(first, first + token_len, '.');
    if (second == NULL) goto done;
    third = ngx_strlchr(second + 1, first + token_len, '.');
    if (third == NULL || ngx_strlchr(third + 1, first + token_len, '.') != NULL) goto done;
    signing_len = (size_t) (third - first);
    signature_len = (size_t) (first + token_len - third - 1);
    if (signing_len == 0 || signature_len == 0
        || ngx_http_qp_mldsa_decode(third + 1, signature_len,
               ctx->signature, QP_SIGNATURE_LEN) != NGX_OK) goto done;

    result = NGX_ERROR;
    key_ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
    if (key_ctx == NULL || EVP_PKEY_fromdata_init(key_ctx) <= 0) goto done;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
        ctx->public_key, QP_PUBLIC_KEY_LEN);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata(key_ctx, &key, EVP_PKEY_PUBLIC_KEY, params) <= 0) goto done;

    md_ctx = EVP_MD_CTX_new();
    if (md_ctx == NULL || EVP_DigestVerifyInit(md_ctx, NULL, NULL, NULL, key) <= 0) goto done;
    {
        int verify_result = EVP_DigestVerify(md_ctx, ctx->signature,
            QP_SIGNATURE_LEN, first, signing_len);
        if (verify_result < 0) goto done;
        if (verify_result == 1) {
            ctx->valid = 1;
        }
    }
    result = NGX_OK;

done:
    EVP_MD_CTX_free(md_ctx);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(key_ctx);
    return result;
}

static ngx_int_t
ngx_http_qp_mldsa_decode(const u_char *src, size_t src_len,
    unsigned char *dst, size_t expected_len)
{
    size_t i, out_len, pad;
    int decoded;
    u_char input[8192];

    /* Require the canonical unpadded base64url length before EVP can write.
     * EVP_DecodeBlock writes up to 3 bytes beyond the decoded payload for
     * padding, so the caller's +3 slack remains sufficient after this bound. */
    if (expected_len == 0 || src_len != (expected_len * 8 + 5) / 6
        || src_len >= sizeof(input)) return NGX_ERROR;
    out_len = 0;
    for (i = 0; i < src_len; i++) {
        u_char c = src[i];
        if (c == '-') c = '+';
        else if (c == '_') c = '/';
        else if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                   || (c >= '0' && c <= '9'))) return NGX_ERROR;
        input[out_len++] = c;
    }
    if (out_len % 4 == 1) return NGX_ERROR;
    pad = (4 - (out_len % 4)) % 4;
    for (i = 0; i < pad; i++) input[out_len++] = '=';
    decoded = EVP_DecodeBlock(dst, input, (int) out_len);
    if (decoded < 0) return NGX_ERROR;
    decoded -= (int) pad;
    return decoded == (int) expected_len ? NGX_OK : NGX_ERROR;
}
