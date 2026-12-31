#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "include/p11-kit/pkcs11.h"

#define QP_BODY_MAX 16384
#define QP_PUBLIC_KEY_LEN 1952
#define QP_SIGNATURE_LEN 3309
#define QP_HS256_SIGNATURE_LEN 32
#define QP_TOKEN_MAX 12000

typedef struct {
    ngx_http_request_t *request;
    size_t body_len;
    u_char body[QP_BODY_MAX];
    unsigned char public_key[QP_PUBLIC_KEY_LEN + 3];
    unsigned char signature[QP_SIGNATURE_LEN + 3];
    ngx_uint_t algorithm;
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
static ngx_int_t ngx_http_qp_hs256_verify(ngx_http_qp_mldsa_ctx_t *ctx);
static ngx_int_t ngx_http_qp_pkcs11_verify(const u_char *input, size_t input_len,
    const unsigned char signature[QP_HS256_SIGNATURE_LEN]);
static ngx_int_t ngx_http_qp_mldsa_decode(const u_char *src, size_t src_len,
    unsigned char *dst, size_t expected_len);
static void ngx_http_qp_mldsa_set_result(ngx_http_request_t *r, const char *value);

static ngx_str_t ngx_http_qp_mldsa_pool_name = ngx_string("qprotect_mldsa_verify");
static ngx_str_t ngx_http_qp_mldsa_decision_name = ngx_string("qprotect_session_decision");
static ngx_str_t ngx_http_qp_algorithm_name = ngx_string("qprotect_session_algorithm");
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
    ngx_table_elt_t *public_key, *jws, *hs_jws, *token_header;
    ngx_http_variable_value_t *decision;
    ngx_http_variable_value_t *algorithm;
    ngx_uint_t public_duplicates, jws_duplicates, hs_jws_duplicates;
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
    hs_jws = ngx_http_qp_mldsa_find_header(r, "X-QProtect-HS256-Token",
        sizeof("X-QProtect-HS256-Token") - 1, &hs_jws_duplicates);
    decision = ngx_http_get_variable(r, &ngx_http_qp_mldsa_decision_name,
        ngx_hash_key_lc(ngx_http_qp_mldsa_decision_name.data,
            ngx_http_qp_mldsa_decision_name.len));

    /* The NGINX variable is not client controlled. Lua must explicitly allow
     * a public route or confirm signature verification before content runs. */
    if (decision == NULL || decision->not_found) return NGX_HTTP_UNAUTHORIZED;
    if (decision->len == sizeof("public") - 1
        && ngx_strncmp(decision->data, "public", sizeof("public") - 1) == 0) {
        return (public_key == NULL && jws == NULL && hs_jws == NULL)
            ? NGX_DECLINED : NGX_HTTP_UNAUTHORIZED;
    }
    if (decision->len != sizeof("verified") - 1
        || ngx_strncmp(decision->data, "verified", sizeof("verified") - 1) != 0) {
        return NGX_HTTP_UNAUTHORIZED;
    }
    algorithm = ngx_http_get_variable(r, &ngx_http_qp_algorithm_name,
        ngx_hash_key_lc(ngx_http_qp_algorithm_name.data, ngx_http_qp_algorithm_name.len));
    if (algorithm == NULL || algorithm->not_found) {
        return NGX_HTTP_UNAUTHORIZED;
    }

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_qp_mldsa_ctx_t));
    if (ctx == NULL) return NGX_HTTP_INTERNAL_SERVER_ERROR;
    ctx->request = r;
    if (algorithm->len == sizeof("ML-DSA-65") - 1
        && ngx_strncmp(algorithm->data, "ML-DSA-65", sizeof("ML-DSA-65") - 1) == 0) {
        token_header = jws;
        if (public_key == NULL || public_duplicates || hs_jws != NULL
            || token_header == NULL || jws_duplicates || public_key->value.len == 0
            || token_header->value.len == 0 || token_header->value.len > QP_TOKEN_MAX
            || public_key->value.len + token_header->value.len + 1 > QP_BODY_MAX) {
            return NGX_HTTP_UNAUTHORIZED;
        }
        len = public_key->value.len;
        ngx_memcpy(ctx->body, public_key->value.data, len);
        ctx->body[len++] = '\n';
        ngx_memcpy(ctx->body + len, token_header->value.data, token_header->value.len);
        ctx->body_len = len + token_header->value.len;
        ctx->algorithm = 1;
    } else if (algorithm->len == sizeof("HS256") - 1
        && ngx_strncmp(algorithm->data, "HS256", sizeof("HS256") - 1) == 0) {
        token_header = hs_jws;
        if (public_key != NULL || jws != NULL || token_header == NULL
            || hs_jws_duplicates || token_header->value.len == 0
            || token_header->value.len > sizeof(ctx->body)) {
            return NGX_HTTP_UNAUTHORIZED;
        }
        ngx_memcpy(ctx->body, token_header->value.data, token_header->value.len);
        ctx->body_len = token_header->value.len;
        ctx->algorithm = 2;
    } else {
        return NGX_HTTP_UNAUTHORIZED;
    }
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
    if ((ctx->algorithm == 1 && ngx_http_qp_mldsa_verify(ctx) != NGX_OK)
        || (ctx->algorithm == 2 && ngx_http_qp_hs256_verify(ctx) != NGX_OK)) {
        ctx->failed = 1;
        ngx_log_error(NGX_LOG_ERR, log, 0, "session verifier backend failed");
    }
    (void) log;
}

static ngx_int_t
ngx_http_qp_hs256_verify(ngx_http_qp_mldsa_ctx_t *ctx)
{
    u_char *first, *second, *third;
    size_t token_len, signing_len, signature_len;
    unsigned char signature[QP_HS256_SIGNATURE_LEN];

    token_len = ctx->body_len;
    first = ctx->body;
    second = ngx_strlchr(first, first + token_len, '.');
    if (second == NULL) return NGX_ERROR;
    third = ngx_strlchr(second + 1, first + token_len, '.');
    if (third == NULL || ngx_strlchr(third + 1, first + token_len, '.') != NULL) {
        return NGX_ERROR;
    }
    signing_len = (size_t) (third - first);
    signature_len = (size_t) (first + token_len - third - 1);
    if (signing_len == 0 || signature_len == 0
        || ngx_http_qp_mldsa_decode(third + 1, signature_len,
            signature, QP_HS256_SIGNATURE_LEN) != NGX_OK) {
        return NGX_ERROR;
    }
    {
        ngx_int_t verified = ngx_http_qp_pkcs11_verify(first, signing_len, signature);
        if (verified == NGX_ERROR) return NGX_ERROR;
        ctx->valid = (verified == NGX_OK);
    }
    return NGX_OK;
}

static pthread_once_t ngx_http_qp_pkcs11_once = PTHREAD_ONCE_INIT;
static void *ngx_http_qp_pkcs11_handle;
static CK_FUNCTION_LIST_PTR ngx_http_qp_pkcs11;
static CK_RV ngx_http_qp_pkcs11_init_rv = CKR_GENERAL_ERROR;

/* PKCS#11 object handles are session-scoped; keep each session exclusive to
 * the verifier thread that owns it. Never copy the HSM key value into QProtect. */
typedef struct {
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE key;
    ngx_uint_t ready;
} ngx_http_qp_pkcs11_thread_session_t;

static pthread_once_t ngx_http_qp_pkcs11_thread_key_once = PTHREAD_ONCE_INIT;
static pthread_key_t ngx_http_qp_pkcs11_thread_key;
static int ngx_http_qp_pkcs11_thread_key_rv = -1;

static void ngx_http_qp_pkcs11_thread_session_destroy(void *opaque);
static void ngx_http_qp_pkcs11_thread_key_initialize(void);
static void ngx_http_qp_pkcs11_thread_session_reset(
    ngx_http_qp_pkcs11_thread_session_t *cached);
static ngx_int_t ngx_http_qp_pkcs11_thread_session_initialize(
    ngx_http_qp_pkcs11_thread_session_t *cached,
    const char *token_label, const char *key_label);

static void
ngx_http_qp_pkcs11_initialize(void)
{
    const char *module_path;
    CK_C_GetFunctionList get_function_list;

    module_path = getenv("QPROTECT_PKCS11_MODULE");
    if (module_path == NULL || module_path[0] != '/') return;
    ngx_http_qp_pkcs11_handle = dlopen(module_path, RTLD_NOW | RTLD_LOCAL);
    if (ngx_http_qp_pkcs11_handle == NULL) return;
    get_function_list = (CK_C_GetFunctionList) dlsym(ngx_http_qp_pkcs11_handle,
        "C_GetFunctionList");
    if (get_function_list == NULL || get_function_list(&ngx_http_qp_pkcs11) != CKR_OK
        || ngx_http_qp_pkcs11 == NULL) return;
    {
        CK_C_INITIALIZE_ARGS initialize_args;
        ngx_memzero(&initialize_args, sizeof(initialize_args));
        initialize_args.flags = CKF_OS_LOCKING_OK;
        ngx_http_qp_pkcs11_init_rv = ngx_http_qp_pkcs11->C_Initialize(&initialize_args);
    }
    if (ngx_http_qp_pkcs11_init_rv == CKR_CRYPTOKI_ALREADY_INITIALIZED) {
        ngx_http_qp_pkcs11_init_rv = CKR_OK;
    }
}

static ngx_int_t
ngx_http_qp_pkcs11_read_pin(char *pin, size_t capacity, size_t *pin_len)
{
    const char *path;
    struct stat st;
    ssize_t count;
    int fd;

    path = getenv("QPROTECT_PKCS11_PIN_FILE");
    if (path == NULL || path[0] != '/') return NGX_ERROR;
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return NGX_ERROR;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0
        || (size_t) st.st_size >= capacity || (st.st_mode & 0037) != 0) {
        close(fd);
        return NGX_ERROR;
    }
    count = read(fd, pin, capacity - 1);
    close(fd);
    if (count <= 0 || (size_t) count >= capacity) return NGX_ERROR;
    while (count > 0 && (pin[count - 1] == '\n' || pin[count - 1] == '\r')) count--;
    if (count <= 0) return NGX_ERROR;
    pin[count] = '\0';
    *pin_len = (size_t) count;
    return NGX_OK;
}

static ngx_int_t
ngx_http_qp_pkcs11_verify(const u_char *input, size_t input_len,
    const unsigned char signature[QP_HS256_SIGNATURE_LEN])
{
    const char *token_label, *key_label;
    ngx_http_qp_pkcs11_thread_session_t *cached;
    CK_MECHANISM mechanism = { CKM_SHA256_HMAC, NULL_PTR, 0 };
    CK_RV rv;
    ngx_uint_t attempt;

    if (pthread_once(&ngx_http_qp_pkcs11_once, ngx_http_qp_pkcs11_initialize) != 0
        || ngx_http_qp_pkcs11 == NULL || ngx_http_qp_pkcs11_init_rv != CKR_OK) {
        return NGX_ERROR;
    }
    if (pthread_once(&ngx_http_qp_pkcs11_thread_key_once,
            ngx_http_qp_pkcs11_thread_key_initialize) != 0
        || ngx_http_qp_pkcs11_thread_key_rv != 0) {
        return NGX_ERROR;
    }

    token_label = getenv("QPROTECT_PKCS11_TOKEN_LABEL");
    key_label = getenv("QPROTECT_PKCS11_KEY_LABEL");
    if (token_label == NULL || token_label[0] == '\0' || ngx_strlen((u_char *) token_label) > 32
        || key_label == NULL || key_label[0] == '\0' || ngx_strlen((u_char *) key_label) > 128) {
        return NGX_ERROR;
    }

    cached = pthread_getspecific(ngx_http_qp_pkcs11_thread_key);
    if (cached == NULL) {
        cached = calloc(1, sizeof(*cached));
        if (cached == NULL) return NGX_ERROR;
        cached->session = CK_INVALID_HANDLE;
        if (pthread_setspecific(ngx_http_qp_pkcs11_thread_key, cached) != 0) {
            free(cached);
            return NGX_ERROR;
        }
    }
    for (attempt = 0; attempt < 2; attempt++) {
        if (!cached->ready
            && ngx_http_qp_pkcs11_thread_session_initialize(cached, token_label, key_label)
                != NGX_OK) {
            ngx_http_qp_pkcs11_thread_session_reset(cached);
            continue;
        }

        rv = ngx_http_qp_pkcs11->C_VerifyInit(cached->session, &mechanism, cached->key);
        if (rv == CKR_OK) {
            rv = ngx_http_qp_pkcs11->C_Verify(cached->session, (CK_BYTE_PTR) input,
                (CK_ULONG) input_len, (CK_BYTE_PTR) signature, QP_HS256_SIGNATURE_LEN);
            if (rv == CKR_OK) return NGX_OK;
            if (rv == CKR_SIGNATURE_INVALID || rv == CKR_SIGNATURE_LEN_RANGE) {
                return NGX_DECLINED;
            }
        }

        ngx_http_qp_pkcs11_thread_session_reset(cached);
    }

    return NGX_ERROR;
}

static void
ngx_http_qp_pkcs11_thread_key_initialize(void)
{
    ngx_http_qp_pkcs11_thread_key_rv = pthread_key_create(
        &ngx_http_qp_pkcs11_thread_key, ngx_http_qp_pkcs11_thread_session_destroy);
}

static void
ngx_http_qp_pkcs11_thread_session_reset(ngx_http_qp_pkcs11_thread_session_t *cached)
{
    if (cached == NULL) return;
    if (cached->session != CK_INVALID_HANDLE && ngx_http_qp_pkcs11 != NULL) {
        (void) ngx_http_qp_pkcs11->C_CloseSession(cached->session);
    }
    cached->session = CK_INVALID_HANDLE;
    cached->key = CK_INVALID_HANDLE;
    cached->ready = 0;
}

static void
ngx_http_qp_pkcs11_thread_session_destroy(void *opaque)
{
    ngx_http_qp_pkcs11_thread_session_t *cached = opaque;
    if (cached == NULL) return;
    ngx_http_qp_pkcs11_thread_session_reset(cached);
    OPENSSL_cleanse(cached, sizeof(*cached));
    free(cached);
}

static ngx_int_t
ngx_http_qp_pkcs11_thread_session_initialize(ngx_http_qp_pkcs11_thread_session_t *cached,
    const char *token_label, const char *key_label)
{
    CK_SLOT_ID_PTR slots = NULL;
    CK_ULONG slot_count = 0, matching_count = 0, object_count = 0;
    CK_SLOT_ID matching_slot = 0;
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE objects[2];
    CK_OBJECT_CLASS object_class = CKO_SECRET_KEY;
    CK_ATTRIBUTE search[2];
    CK_ATTRIBUTE key_length_attribute;
    CK_ULONG key_length = 0;
    CK_TOKEN_INFO token_info;
    char pin[4096];
    size_t pin_len = 0;
    CK_RV rv;
    ngx_int_t result = NGX_ERROR;
    CK_ULONG i;
    ngx_uint_t find_started = 0;

    ngx_memzero(pin, sizeof(pin));
    if (ngx_http_qp_pkcs11_read_pin(pin, sizeof(pin), &pin_len) != NGX_OK) goto done;
    rv = ngx_http_qp_pkcs11->C_GetSlotList(CK_TRUE, NULL_PTR, &slot_count);
    if (rv != CKR_OK || slot_count == 0 || slot_count > 4096) goto done;
    slots = calloc(slot_count, sizeof(*slots));
    if (slots == NULL) goto done;
    rv = ngx_http_qp_pkcs11->C_GetSlotList(CK_TRUE, slots, &slot_count);
    if (rv != CKR_OK) goto done;
    for (i = 0; i < slot_count; i++) {
        size_t label_len;
        rv = ngx_http_qp_pkcs11->C_GetTokenInfo(slots[i], &token_info);
        if (rv != CKR_OK) continue;
        label_len = sizeof(token_info.label);
        while (label_len > 0 && token_info.label[label_len - 1] == ' ') label_len--;
        if (label_len == ngx_strlen((u_char *) token_label)
            && ngx_memcmp(token_info.label, token_label, label_len) == 0) {
            matching_slot = slots[i];
            matching_count++;
        }
    }
    if (matching_count != 1) goto done;
    rv = ngx_http_qp_pkcs11->C_OpenSession(matching_slot, CKF_SERIAL_SESSION,
        NULL_PTR, NULL_PTR, &session);
    if (rv != CKR_OK) goto done;
    rv = ngx_http_qp_pkcs11->C_Login(session, CKU_USER, (CK_UTF8CHAR_PTR) pin, (CK_ULONG) pin_len);
    if (rv != CKR_OK && rv != CKR_USER_ALREADY_LOGGED_IN) goto done;
    search[0].type = CKA_CLASS;
    search[0].pValue = &object_class;
    search[0].ulValueLen = sizeof(object_class);
    search[1].type = CKA_LABEL;
    search[1].pValue = (void *) key_label;
    search[1].ulValueLen = (CK_ULONG) ngx_strlen((u_char *) key_label);
    rv = ngx_http_qp_pkcs11->C_FindObjectsInit(session, search, 2);
    if (rv != CKR_OK) goto done;
    find_started = 1;
    rv = ngx_http_qp_pkcs11->C_FindObjects(session, objects, 2, &object_count);
    {
        CK_RV final_rv = ngx_http_qp_pkcs11->C_FindObjectsFinal(session);
        find_started = 0;
        if (rv == CKR_OK && final_rv != CKR_OK) rv = final_rv;
    }
    if (rv != CKR_OK || object_count != 1) goto done;
    key_length_attribute.type = CKA_VALUE_LEN;
    key_length_attribute.pValue = &key_length;
    key_length_attribute.ulValueLen = sizeof(key_length);
    rv = ngx_http_qp_pkcs11->C_GetAttributeValue(session, objects[0],
        &key_length_attribute, 1);
    if (rv != CKR_OK || key_length < 32) goto done;
    cached->session = session;
    cached->key = objects[0];
    cached->ready = 1;
    session = CK_INVALID_HANDLE;
    result = NGX_OK;

done:
    if (find_started) (void) ngx_http_qp_pkcs11->C_FindObjectsFinal(session);
    if (session != CK_INVALID_HANDLE) (void) ngx_http_qp_pkcs11->C_CloseSession(session);
    if (slots != NULL) free(slots);
    OPENSSL_cleanse(pin, sizeof(pin));
    return result;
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
