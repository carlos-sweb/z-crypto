#include "zcrypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static void test_meta_and_uuid(void) {
    CHECK(zcrypto_abi_version() == ZCRYPTO_ABI_VERSION);
    CHECK(strcmp(zcrypto_version(), "0.3.0") == 0);

    char u4[36];
    zcrypto_uuid_v4(u4);
    CHECK(u4[8] == '-' && u4[13] == '-' && u4[14] == '4' && u4[18] == '-' && u4[23] == '-');

    char u7[36];
    zcrypto_uuid_v7(u7);
    CHECK(u7[8] == '-' && u7[13] == '-' && u7[14] == '7' && u7[18] == '-' && u7[23] == '-');

    /* Freeing NULL is a safe no-op */
    zcrypto_bytes_t znull = { NULL, 0 };
    zcrypto_bytes_free(znull);
}

static void test_random(void) {
    uint8_t a[16], b[16];
    zcrypto_random_bytes(a, 16);
    zcrypto_random_bytes(b, 16);
    CHECK(memcmp(a, b, 16) != 0);

    int64_t val = 0;
    CHECK(zcrypto_random_int(-10, 10, &val) == ZCRYPTO_ERR_OK);
    CHECK(val >= -10 && val <= 10);
    CHECK(zcrypto_random_int(10, -10, &val) == ZCRYPTO_ERR_INVALID_RANGE);

    /* NULL alphabet -> default alphabet; len == 0 -> non-NULL empty sentinel */
    uint32_t err = 99;
    zcrypto_bytes_t s0 = zcrypto_random_string(0, NULL, 0, &err);
    CHECK(err == ZCRYPTO_ERR_OK && s0.ptr != NULL && s0.len == 0);
    zcrypto_bytes_free(s0);

    zcrypto_bytes_t s1 = zcrypto_random_string(24, NULL, 0, &err);
    CHECK(err == ZCRYPTO_ERR_OK && s1.ptr != NULL && s1.len == 24);
    zcrypto_bytes_free(s1);

    /* Explicit empty alphabet ("", 0) != NULL (must reject) */
    const uint8_t empty_alpha[1] = { 0 };
    zcrypto_bytes_t s_bad = zcrypto_random_string(8, empty_alpha, 0, &err);
    CHECK(err != ZCRYPTO_ERR_OK && s_bad.ptr == NULL);
    zcrypto_bytes_free(s_bad);
}

static void test_hash_and_hmac(void) {
    const uint8_t abc[3] = { 'a', 'b', 'c' };
    uint8_t d256[32];
    zcrypto_hash_sha256(abc, 3, d256);
    /* SHA-256("abc") starts with ba 78 16 bf and ends with 00 15 ad */
    CHECK(d256[0] == 0xba && d256[1] == 0x78 && d256[30] == 0x15 && d256[31] == 0xad);

    uint8_t d512[64];
    zcrypto_hash_sha512(NULL, 0, d512);
    CHECK(d512[0] == 0xcf && d512[1] == 0x83);

    uint8_t b3[32];
    zcrypto_hash_blake3(NULL, 0, b3);
    CHECK(b3[0] == 0xaf && b3[1] == 0x13);

    const uint8_t k1[4] = { 'k', 'e', 'y', '1' };
    const uint8_t k2[4] = { 'k', 'e', 'y', '2' };
    uint8_t m1[32], m2[32], m512[64];
    zcrypto_hmac_sha256(k1, 4, abc, 3, m1);
    zcrypto_hmac_sha256(k2, 4, abc, 3, m2);
    CHECK(memcmp(m1, m2, 32) != 0);
    zcrypto_hmac_sha512(k1, 4, abc, 3, m512);
    CHECK(m512[0] != 0 || m512[63] != 0);
}

static void test_aead(void) {
    uint8_t key[32], bad_key[32];
    zcrypto_random_bytes(key, 32);
    zcrypto_random_bytes(bad_key, 32);

    const uint8_t pt[] = "top secret";
    const uint8_t aad[] = "ctx";
    uint32_t err = 99;

    /* Wrong key length -> ZCRYPTO_ERR_INVALID_KEY_LENGTH */
    zcrypto_bytes_t bad_enc = zcrypto_aead_encrypt(key, 16, pt, 10, NULL, 0, &err);
    CHECK(err == ZCRYPTO_ERR_INVALID_KEY_LENGTH && bad_enc.ptr == NULL);

    /* Round-trip */
    zcrypto_bytes_t blob = zcrypto_aead_encrypt(key, 32, pt, 10, aad, 3, &err);
    CHECK(err == ZCRYPTO_ERR_OK && blob.ptr != NULL && blob.len > 10);

    zcrypto_bytes_t dec = zcrypto_aead_decrypt(key, 32, blob.ptr, blob.len, aad, 3, &err);
    CHECK(err == ZCRYPTO_ERR_OK && dec.ptr != NULL && dec.len == 10 && memcmp(dec.ptr, pt, 10) == 0);
    zcrypto_bytes_free(dec);

    /* Wrong key -> authentication failure */
    zcrypto_bytes_t dec_bad = zcrypto_aead_decrypt(bad_key, 32, blob.ptr, blob.len, aad, 3, &err);
    CHECK(err == ZCRYPTO_ERR_AUTHENTICATION_FAILED && dec_bad.ptr == NULL);
    zcrypto_bytes_free(blob);

    /* Empty plaintext -> non-NULL empty sentinel on decrypt */
    zcrypto_bytes_t blob0 = zcrypto_aead_encrypt(key, 32, NULL, 0, NULL, 0, &err);
    CHECK(err == ZCRYPTO_ERR_OK && blob0.ptr != NULL);
    zcrypto_bytes_t dec0 = zcrypto_aead_decrypt(key, 32, blob0.ptr, blob0.len, NULL, 0, &err);
    CHECK(err == ZCRYPTO_ERR_OK && dec0.ptr != NULL && dec0.len == 0);
    zcrypto_bytes_free(dec0);
    zcrypto_bytes_free(blob0);
}

static void test_password(void) {
    const uint8_t pw[] = "hunter2";
    const uint8_t wrong[] = "hunter3";
    uint32_t err = 99;
    zcrypto_bytes_t phc = zcrypto_password_hash(pw, 7, &err);
    CHECK(err == ZCRYPTO_ERR_OK && phc.ptr != NULL && phc.len > 20);

    bool ok = false;
    CHECK(zcrypto_password_verify(phc.ptr, phc.len, pw, 7, &ok) == ZCRYPTO_ERR_OK && ok == true);
    CHECK(zcrypto_password_verify(phc.ptr, phc.len, wrong, 7, &ok) == ZCRYPTO_ERR_OK && ok == false);
    zcrypto_bytes_free(phc);
}

static void test_base32(void) {
    const uint8_t src[] = "foobar";
    uint32_t err = 99;
    zcrypto_bytes_t enc = zcrypto_base32_encode(src, 6, &err);
    CHECK(err == ZCRYPTO_ERR_OK && enc.len == 16 && memcmp(enc.ptr, "MZXW6YTBOI======", 16) == 0);

    zcrypto_bytes_t dec = zcrypto_base32_decode(enc.ptr, enc.len, &err);
    CHECK(err == ZCRYPTO_ERR_OK && dec.len == 6 && memcmp(dec.ptr, "foobar", 6) == 0);
    zcrypto_bytes_free(enc);
    zcrypto_bytes_free(dec);

    /* Empty encode/decode -> non-NULL empty sentinel */
    zcrypto_bytes_t e0 = zcrypto_base32_encode(NULL, 0, &err);
    CHECK(err == ZCRYPTO_ERR_OK && e0.ptr != NULL && e0.len == 0);
    zcrypto_bytes_free(e0);
}

static void test_totp_and_jws(void) {
    const uint8_t secret[] = "12345678901234567890";
    char code[9];
    size_t clen = 0;

    CHECK(zcrypto_hotp(secret, 20, 0, 6, code, &clen) == ZCRYPTO_ERR_OK);
    CHECK(clen == 6 && memcmp(code, "755224", 6) == 0);

    CHECK(zcrypto_totp(secret, 20, 59, 30, 8, code, &clen) == ZCRYPTO_ERR_OK);
    CHECK(clen == 8 && memcmp(code, "94287082", 8) == 0);

    CHECK(zcrypto_totp_now(secret, 20, 30, 6, code, &clen) == ZCRYPTO_ERR_OK && clen == 6);

    bool ok = false;
    const uint8_t c_ok[] = "94287082";
    CHECK(zcrypto_verify_totp(secret, 20, c_ok, 8, 59 + 30, 30, 8, 1, &ok) == ZCRYPTO_ERR_OK && ok == true);
    CHECK(zcrypto_hotp(secret, 20, 0, 10, code, &clen) == ZCRYPTO_ERR_INVALID_DIGITS);

    /* JWS */
    const uint8_t hdr[] = "{\"alg\":\"HS256\"}";
    const uint8_t pay[] = "{\"sub\":\"1\"}";
    const uint8_t key[] = "jwt-key";
    uint32_t err = 99;
    zcrypto_bytes_t tok = zcrypto_jws_sign(hdr, sizeof(hdr) - 1, pay, sizeof(pay) - 1, key, 7, &err);
    CHECK(err == ZCRYPTO_ERR_OK && tok.ptr != NULL && tok.len > 0);

    zcrypto_jws_verified_t v = zcrypto_jws_verify(tok.ptr, tok.len, key, 7);
    CHECK(v.err_code == ZCRYPTO_ERR_OK);
    CHECK(v.header.len == sizeof(hdr) - 1 && memcmp(v.header.ptr, hdr, v.header.len) == 0);
    CHECK(v.payload.len == sizeof(pay) - 1 && memcmp(v.payload.ptr, pay, v.payload.len) == 0);
    zcrypto_jws_verified_free(v);

    const uint8_t bad_key[] = "wrong-k";
    zcrypto_jws_verified_t vb = zcrypto_jws_verify(tok.ptr, tok.len, bad_key, 7);
    CHECK(vb.err_code == ZCRYPTO_ERR_INVALID_TOKEN && vb.header.ptr == NULL);
    zcrypto_jws_verified_free(vb);
    zcrypto_bytes_free(tok);
}

int main(void) {
    test_meta_and_uuid();
    test_random();
    test_hash_and_hmac();
    test_aead();
    test_password();
    test_base32();
    test_totp_and_jws();
    return 0;
}
