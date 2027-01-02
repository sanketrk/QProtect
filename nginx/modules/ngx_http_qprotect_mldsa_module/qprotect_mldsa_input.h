#ifndef QPROTECT_MLDSA_INPUT_H
#define QPROTECT_MLDSA_INPUT_H

#include <stddef.h>

#define QP_BODY_MAX 16384
#define QP_PUBLIC_KEY_LEN 1952
#define QP_SIGNATURE_LEN 3309
#define QP_HS256_SIGNATURE_LEN 32
#define QP_TOKEN_MAX 12000

int qp_prepare_mldsa_input(const unsigned char *public_key, size_t public_key_len,
    const unsigned char *token, size_t token_len, unsigned char *dst,
    size_t dst_cap, size_t *out_len);

int qp_decode_base64url_exact(const unsigned char *src, size_t src_len,
    unsigned char *dst, size_t dst_cap, size_t expected_len);

#endif
