#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../nginx/modules/ngx_http_qprotect_mldsa_module/qprotect_mldsa_input.h"

static const unsigned char alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned char public_key[QP_BODY_MAX];
    unsigned char token[QP_BODY_MAX];
    unsigned char body[QP_BODY_MAX];
    unsigned char decoded[QP_SIGNATURE_LEN + 3];
    unsigned char encoded[8192];
    size_t public_key_len, token_len, out_len = 0, encoded_len, expected_len;
    size_t dst_cap;
    size_t i;

    if (size < 8) return 0;
    public_key_len = ((size_t) data[0] << 8) | data[1];
    token_len = ((size_t) data[2] << 8) | data[3];
    encoded_len = (((size_t) data[4] << 8) | data[5]) % sizeof(encoded);
    expected_len = (data[6] % 3 == 0) ? QP_HS256_SIGNATURE_LEN
        : (data[6] % 3 == 1) ? QP_PUBLIC_KEY_LEN : QP_SIGNATURE_LEN;
    dst_cap = ((size_t) data[7] * sizeof(decoded)) / 255;

    for (i = 0; i < sizeof(public_key); i++) {
        public_key[i] = data[(i + 8) % size];
        token[i] = data[(i * 7 + 8) % size];
    }
    for (i = 0; i < encoded_len; i++) {
        encoded[i] = alphabet[data[(i * 13 + 8) % size] % (sizeof(alphabet) - 1)];
    }

    if (qp_prepare_mldsa_input(public_key, public_key_len, token, token_len,
            body, sizeof(body), &out_len)) {
        if (out_len > sizeof(body) || out_len != public_key_len + token_len + 1
            || body[public_key_len] != '\n') abort();
    }

    (void) qp_decode_base64url_exact(encoded, encoded_len, decoded, dst_cap,
        expected_len);
    return 0;
}

#ifdef QP_FUZZ_STANDALONE
int
main(void)
{
    static const uint16_t lengths[] = {
        0, 1, 31, 32, 33, 1951, 1952, 1953, 2603, 3309, 4412,
        8191, 8192, 9999, 10000, 12000, 16380, 16383, 16384, 65535
    };
    uint8_t input[8192];
    size_t round, i;
    uint32_t state = 0x51f15eedU;

    for (round = 0; round < 200000; round++) {
        for (i = 0; i < sizeof(input); i++) {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            input[i] = (uint8_t) state;
        }
        input[0] = (uint8_t) (lengths[round % (sizeof(lengths) / sizeof(lengths[0]))] >> 8);
        input[1] = (uint8_t) lengths[round % (sizeof(lengths) / sizeof(lengths[0]))];
        input[2] = (uint8_t) (lengths[(round * 3) % (sizeof(lengths) / sizeof(lengths[0]))] >> 8);
        input[3] = (uint8_t) lengths[(round * 3) % (sizeof(lengths) / sizeof(lengths[0]))];
        input[4] = (uint8_t) (round >> 8);
        input[5] = (uint8_t) round;
        input[6] = (uint8_t) round;
        input[7] = (uint8_t) round;
        LLVMFuzzerTestOneInput(input, sizeof(input));
    }
    return 0;
}
#endif
