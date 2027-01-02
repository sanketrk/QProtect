#include "qprotect_mldsa_input.h"

#include <string.h>
#include <openssl/evp.h>

int
qp_prepare_mldsa_input(const unsigned char *public_key, size_t public_key_len,
    const unsigned char *token, size_t token_len, unsigned char *dst,
    size_t dst_cap, size_t *out_len)
{
    if (public_key == NULL || token == NULL || dst == NULL || out_len == NULL
        || public_key_len == 0 || token_len == 0 || token_len > QP_TOKEN_MAX
        || public_key_len >= dst_cap || token_len >= dst_cap - public_key_len) {
        return 0;
    }

    memcpy(dst, public_key, public_key_len);
    dst[public_key_len] = '\n';
    memcpy(dst + public_key_len + 1, token, token_len);
    *out_len = public_key_len + token_len + 1;
    return 1;
}

int
qp_decode_base64url_exact(const unsigned char *src, size_t src_len,
    unsigned char *dst, size_t dst_cap, size_t expected_len)
{
    size_t i, out_len, pad;
    int decoded;
    unsigned char input[8192];

    if (src == NULL || dst == NULL || expected_len == 0
        || dst_cap < expected_len + 3
        || src_len != (expected_len * 8 + 5) / 6
        || src_len >= sizeof(input)) {
        return 0;
    }

    out_len = 0;
    for (i = 0; i < src_len; i++) {
        unsigned char c = src[i];
        if (c == '-') c = '+';
        else if (c == '_') c = '/';
        else if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                   || (c >= '0' && c <= '9'))) return 0;
        input[out_len++] = c;
    }
    if (out_len % 4 == 1) return 0;
    pad = (4 - (out_len % 4)) % 4;
    for (i = 0; i < pad; i++) input[out_len++] = '=';
    decoded = EVP_DecodeBlock(dst, input, (int) out_len);
    if (decoded < 0) return 0;
    decoded -= (int) pad;
    return decoded == (int) expected_len;
}
