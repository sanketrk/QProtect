#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "qprotect_mldsa_input.h"

#define WORKERS 4
#define DEFAULT_WARMUP_SECONDS 30
#define DEFAULT_MEASURE_SECONDS 30

typedef struct {
    uint64_t *samples;
    size_t count;
    size_t capacity;
    uint64_t total_ns;
    uint64_t failures;
} worker_result_t;

static pthread_barrier_t start_barrier;
static pthread_barrier_t phase_barrier;
static worker_result_t results[WORKERS];
static char public_key_b64[QP_PUBLIC_KEY_LEN * 2];
static size_t public_key_b64_len;
static char token[QP_TOKEN_MAX];
static size_t token_len;

static uint64_t
now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(2);
    }
    return (uint64_t) ts.tv_sec * 1000000000ULL + (uint64_t) ts.tv_nsec;
}

static char *
base64url_encode(const unsigned char *input, size_t input_len, size_t *result_len)
{
    size_t encoded_cap = 4 * ((input_len + 2) / 3) + 1;
    unsigned char *encoded = malloc(encoded_cap);
    if (encoded == NULL) return NULL;

    int n = EVP_EncodeBlock(encoded, input, (int) input_len);
    if (n < 0) {
        free(encoded);
        return NULL;
    }
    size_t out = (size_t) n;
    while (out != 0 && encoded[out - 1] == '=') out--;
    for (size_t i = 0; i < out; i++) {
        if (encoded[i] == '+') encoded[i] = '-';
        else if (encoded[i] == '/') encoded[i] = '_';
    }
    encoded[out] = '\0';
    *result_len = out;
    return (char *) encoded;
}

static int
make_test_token(void)
{
    EVP_PKEY_CTX *key_ctx = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *sign_ctx = NULL;
    unsigned char public_key[QP_PUBLIC_KEY_LEN];
    unsigned char *signature = NULL;
    size_t public_key_len = 0, signature_len = 0;
    char *encoded_public = NULL, *encoded_signature = NULL;
    char *encoded_header = NULL, *encoded_payload = NULL;
    size_t encoded_header_len = 0, encoded_payload_len = 0;
    static const unsigned char header[] =
        "{\"alg\":\"ML-DSA-65\",\"typ\":\"JWT\"}";
    static const unsigned char payload[] =
        "{\"sub\":\"perf\",\"aud\":\"qprotect\",\"iss\":\"qprotect\","
        "\"iat\":1800000000,\"exp\":1800000900}";
    char *encoded_signing = NULL;
    size_t encoded_signing_len = 0;
    int ok = 0;

    key_ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", "fips=yes");
    if (key_ctx == NULL || EVP_PKEY_keygen_init(key_ctx) <= 0
        || EVP_PKEY_generate(key_ctx, &key) <= 0) goto done;
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
            public_key, sizeof(public_key), &public_key_len) <= 0
        || public_key_len != QP_PUBLIC_KEY_LEN) goto done;

    encoded_public = base64url_encode(public_key, public_key_len, &public_key_b64_len);
    encoded_header = base64url_encode(header, sizeof(header) - 1, &encoded_header_len);
    encoded_payload = base64url_encode(payload, sizeof(payload) - 1, &encoded_payload_len);
    if (encoded_public == NULL || encoded_header == NULL || encoded_payload == NULL
        || public_key_b64_len >= sizeof(public_key_b64)) goto done;
    memcpy(public_key_b64, encoded_public, public_key_b64_len + 1);

    encoded_signing_len = encoded_header_len + 1 + encoded_payload_len;
    encoded_signing = malloc(encoded_signing_len + 1);
    if (encoded_signing == NULL) goto done;
    memcpy(encoded_signing, encoded_header, encoded_header_len);
    encoded_signing[encoded_header_len] = '.';
    memcpy(encoded_signing + encoded_header_len + 1, encoded_payload, encoded_payload_len);
    encoded_signing[encoded_signing_len] = '\0';

    sign_ctx = EVP_MD_CTX_new();
    if (sign_ctx == NULL
        || EVP_DigestSignInit(sign_ctx, NULL, NULL, NULL, key) <= 0
        || EVP_DigestSign(sign_ctx, NULL, &signature_len,
            (unsigned char *) encoded_signing, encoded_signing_len) <= 0) goto done;
    signature = malloc(signature_len);
    if (signature == NULL
        || EVP_DigestSign(sign_ctx, signature, &signature_len,
            (unsigned char *) encoded_signing, encoded_signing_len) <= 0) goto done;
    encoded_signature = base64url_encode(signature, signature_len, &encoded_signing_len);
    if (encoded_signature == NULL) goto done;
    token_len = encoded_header_len + 1 + encoded_payload_len + 1 + encoded_signing_len;
    if (token_len >= sizeof(token)) goto done;
    memcpy(token, encoded_header, encoded_header_len);
    token[encoded_header_len] = '.';
    memcpy(token + encoded_header_len + 1, encoded_payload, encoded_payload_len);
    token[encoded_header_len + 1 + encoded_payload_len] = '.';
    memcpy(token + encoded_header_len + 2 + encoded_payload_len,
        encoded_signature, encoded_signing_len);
    ok = 1;

done:
    free(encoded_public);
    free(encoded_header);
    free(encoded_payload);
    free(encoded_signing);
    free(encoded_signature);
    free(signature);
    EVP_MD_CTX_free(sign_ctx);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(key_ctx);
    return ok;
}

static int
verify_once(void)
{
    unsigned char body[QP_BODY_MAX];
    unsigned char public_key[QP_PUBLIC_KEY_LEN + 3];
    unsigned char signature[QP_SIGNATURE_LEN + 3];
    size_t body_len = 0;
    unsigned char *newline, *first, *second, *third;
    size_t key_text_len, jws_len, signing_len, signature_text_len;
    EVP_PKEY_CTX *key_ctx = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *md_ctx = NULL;
    OSSL_PARAM params[2];
    int ok = 0;

    if (!qp_prepare_mldsa_input((unsigned char *) public_key_b64,
            public_key_b64_len, (unsigned char *) token, token_len,
            body, sizeof(body), &body_len)) goto done;
    newline = memchr(body, '\n', body_len);
    if (newline == NULL) goto done;
    key_text_len = (size_t) (newline - body);
    jws_len = body_len - key_text_len - 1;
    first = newline + 1;
    second = memchr(first, '.', jws_len);
    if (second == NULL) goto done;
    third = memchr(second + 1, '.', (size_t) (first + jws_len - second - 1));
    if (third == NULL || memchr(third + 1, '.', (size_t) (first + jws_len - third - 1)) != NULL) goto done;
    signing_len = (size_t) (third - first);
    signature_text_len = (size_t) (first + jws_len - third - 1);
    if (signing_len == 0 || signature_text_len == 0
        || !qp_decode_base64url_exact(body, key_text_len, public_key,
            sizeof(public_key), QP_PUBLIC_KEY_LEN)
        || !qp_decode_base64url_exact(third + 1, signature_text_len, signature,
            sizeof(signature), QP_SIGNATURE_LEN)) goto done;

    key_ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", "fips=yes");
    if (key_ctx == NULL || EVP_PKEY_fromdata_init(key_ctx) <= 0) goto done;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
        public_key, QP_PUBLIC_KEY_LEN);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata(key_ctx, &key, EVP_PKEY_PUBLIC_KEY, params) <= 0) goto done;

    md_ctx = EVP_MD_CTX_new();
    if (md_ctx == NULL || EVP_DigestVerifyInit(md_ctx, NULL, NULL, NULL, key) <= 0) goto done;
    ok = EVP_DigestVerify(md_ctx, signature, QP_SIGNATURE_LEN, first, signing_len) == 1;

done:
    EVP_MD_CTX_free(md_ctx);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(key_ctx);
    return ok;
}

static int
append_sample(worker_result_t *result, uint64_t ns)
{
    if (result->count == result->capacity) {
        size_t next_capacity = result->capacity == 0 ? 4096 : result->capacity * 2;
        uint64_t *next = realloc(result->samples, next_capacity * sizeof(uint64_t));
        if (next == NULL) return 0;
        result->samples = next;
        result->capacity = next_capacity;
    }
    result->samples[result->count++] = ns;
    result->total_ns += ns;
    return 1;
}

static void *
worker(void *arg)
{
    worker_result_t *result = arg;
    pthread_barrier_wait(&start_barrier);
    uint64_t deadline = now_ns() + (uint64_t) DEFAULT_WARMUP_SECONDS * 1000000000ULL;
    while (now_ns() < deadline) {
        if (!verify_once()) result->failures++;
    }
    pthread_barrier_wait(&phase_barrier);

    deadline = now_ns() + (uint64_t) DEFAULT_MEASURE_SECONDS * 1000000000ULL;
    while (now_ns() < deadline) {
        uint64_t begin = now_ns();
        int valid = verify_once();
        uint64_t elapsed = now_ns() - begin;
        if (!valid) result->failures++;
        if (!append_sample(result, elapsed)) result->failures++;
    }
    return NULL;
}

static int
compare_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *) a;
    uint64_t y = *(const uint64_t *) b;
    return (x > y) - (x < y);
}

static uint64_t
percentile(const uint64_t *samples, size_t count, unsigned percentile_rank)
{
    size_t index = ((count * percentile_rank + 99) / 100) - 1;
    return samples[index];
}

int
main(void)
{
    pthread_t threads[WORKERS];
    uint64_t total_count = 0, total_ns = 0, failures = 0;
    uint64_t *all_samples = NULL;
    size_t offset = 0;

    if (!make_test_token()) {
        fprintf(stderr, "failed to generate FIPS ML-DSA-65 test token\n");
        return 1;
    }
    if (!verify_once()) {
        fprintf(stderr, "self-check of generated ML-DSA-65 token failed\n");
        return 1;
    }
    pthread_barrier_init(&start_barrier, NULL, WORKERS);
    pthread_barrier_init(&phase_barrier, NULL, WORKERS);
    for (size_t i = 0; i < WORKERS; i++) {
        if (pthread_create(&threads[i], NULL, worker, &results[i]) != 0) {
            perror("pthread_create");
            return 2;
        }
    }
    for (size_t i = 0; i < WORKERS; i++) pthread_join(threads[i], NULL);

    for (size_t i = 0; i < WORKERS; i++) {
        total_count += results[i].count;
        total_ns += results[i].total_ns;
        failures += results[i].failures;
    }
    all_samples = malloc((size_t) total_count * sizeof(uint64_t));
    if (all_samples == NULL) return 2;
    for (size_t i = 0; i < WORKERS; i++) {
        memcpy(all_samples + offset, results[i].samples,
            results[i].count * sizeof(uint64_t));
        offset += results[i].count;
    }
    qsort(all_samples, (size_t) total_count, sizeof(uint64_t), compare_u64);

    printf("OpenSSL provider: FIPS (fips=yes)\n");
    printf("Workers: %d\n", WORKERS);
    printf("Warm-up: %d seconds; measurement: %d seconds\n",
        DEFAULT_WARMUP_SECONDS, DEFAULT_MEASURE_SECONDS);
    printf("Successful operations: %llu\n", (unsigned long long) total_count);
    printf("Aggregate throughput: %.2f operations/s\n",
        total_count / (double) DEFAULT_MEASURE_SECONDS);
    printf("Mean latency: %.3f us\n",
        total_ns / (double) total_count / 1000.0);
    printf("p50: %.3f us\n", percentile(all_samples, (size_t) total_count, 50) / 1000.0);
    printf("p95: %.3f us\n", percentile(all_samples, (size_t) total_count, 95) / 1000.0);
    printf("p99: %.3f us\n", percentile(all_samples, (size_t) total_count, 99) / 1000.0);
    printf("Verification failures: %llu\n", (unsigned long long) failures);

    for (size_t i = 0; i < WORKERS; i++) free(results[i].samples);
    free(all_samples);
    pthread_barrier_destroy(&start_barrier);
    pthread_barrier_destroy(&phase_barrier);
    return failures == 0 ? 0 : 1;
}
