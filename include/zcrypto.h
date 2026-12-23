/* z-crypto C-ABI v1 — Host-agnostic cryptographic primitives library.
 *
 * Namespaces exposed:
 *   - uuid:     v4, v7 (RFC 9562)
 *   - random:   bytes, int, string (CSPRNG)
 *   - hash:     sha256, sha512, blake3
 *   - hmac:     sha256, sha512
 *   - aead:     XChaCha20-Poly1305 encrypt / decrypt
 *   - password: Argon2id PHC hash / verify
 *   - base32:   RFC 4648 encode / decode
 *   - totp:     HOTP (RFC 4226) / TOTP (RFC 6238) / totp_now / verify_totp
 *   - jws:      HS256 compact JWS sign / verify
 *
 * Memory & sentinel contract:
 *   - Output owned buffers use `zcrypto_bytes_t`:
 *       * Valid empty buffer: non-NULL static sentinel with `len == 0`.
 *       * Error / OOM: `ptr == NULL && len == 0` (check `out_err`).
 *       * Always release with `zcrypto_bytes_free()` (safe on NULL/sentinel).
 *   - Required input buffers treat `(NULL, 0)` safely as empty `""`.
 *   - Optional input buffers (`alphabet` in `zcrypto_random_string`, `aad` in
 *     AEAD): `ptr == NULL` means default/absent; `ptr != NULL && len == 0`
 *     means explicit empty slice.
 */
#ifndef ZCRYPTO_H
#define ZCRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZCRYPTO_ABI_VERSION 1u

#define ZCRYPTO_AEAD_KEY_LEN 32u
#define ZCRYPTO_SHA256_LEN   32u
#define ZCRYPTO_SHA512_LEN   64u
#define ZCRYPTO_BLAKE3_LEN   32u
#define ZCRYPTO_UUID_STR_LEN 36u

/* Error codes */
#define ZCRYPTO_ERR_OK                    0u
#define ZCRYPTO_ERR_OUT_OF_MEMORY         1u
#define ZCRYPTO_ERR_INVALID_ARGUMENT      2u
#define ZCRYPTO_ERR_INVALID_RANGE         3u
#define ZCRYPTO_ERR_INVALID_KEY_LENGTH    4u
#define ZCRYPTO_ERR_AUTHENTICATION_FAILED 5u
#define ZCRYPTO_ERR_INVALID_ENCODING      6u
#define ZCRYPTO_ERR_INVALID_DIGITS        7u
#define ZCRYPTO_ERR_INVALID_STEP          8u
#define ZCRYPTO_ERR_INVALID_TOKEN         9u
#define ZCRYPTO_ERR_CRYPTO_FAILED         10u

typedef struct zcrypto_bytes_t {
    const uint8_t *ptr;
    size_t len;
} zcrypto_bytes_t;

typedef struct zcrypto_jws_verified_t {
    zcrypto_bytes_t header;
    zcrypto_bytes_t payload;
    uint32_t err_code;
} zcrypto_jws_verified_t;

/* Metadata & memory */
uint32_t zcrypto_abi_version(void);
const char *zcrypto_version(void);
void zcrypto_bytes_free(zcrypto_bytes_t b);
void zcrypto_jws_verified_free(zcrypto_jws_verified_t v);

/* UUID (RFC 9562) — writes 36 ASCII bytes to caller buffer (no NUL) */
void zcrypto_uuid_v4(char out[36]);
void zcrypto_uuid_v7(char out[36]);

/* Random (CSPRNG) */
void zcrypto_random_bytes(uint8_t *out, size_t len);
uint32_t zcrypto_random_int(int64_t min, int64_t max, int64_t *out);
zcrypto_bytes_t zcrypto_random_string(
    size_t len,
    const uint8_t *alphabet,
    size_t alphabet_len,
    uint32_t *out_err
);

/* Hash */
void zcrypto_hash_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void zcrypto_hash_sha512(const uint8_t *data, size_t len, uint8_t out[64]);
void zcrypto_hash_blake3(const uint8_t *data, size_t len, uint8_t out[32]);

/* HMAC */
void zcrypto_hmac_sha256(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *data,
    size_t data_len,
    uint8_t out[32]
);
void zcrypto_hmac_sha512(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *data,
    size_t data_len,
    uint8_t out[64]
);

/* AEAD (XChaCha20-Poly1305) */
zcrypto_bytes_t zcrypto_aead_encrypt(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    uint32_t *out_err
);
zcrypto_bytes_t zcrypto_aead_decrypt(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *blob,
    size_t blob_len,
    const uint8_t *aad,
    size_t aad_len,
    uint32_t *out_err
);

/* Password (Argon2id PHC) */
zcrypto_bytes_t zcrypto_password_hash(
    const uint8_t *password,
    size_t password_len,
    uint32_t *out_err
);
uint32_t zcrypto_password_verify(
    const uint8_t *phc,
    size_t phc_len,
    const uint8_t *password,
    size_t password_len,
    bool *out_ok
);

/* Base32 (RFC 4648) */
zcrypto_bytes_t zcrypto_base32_encode(
    const uint8_t *data,
    size_t len,
    uint32_t *out_err
);
zcrypto_bytes_t zcrypto_base32_decode(
    const uint8_t *encoded,
    size_t len,
    uint32_t *out_err
);

/* TOTP / HOTP (RFC 4226 / RFC 6238) */
uint32_t zcrypto_hotp(
    const uint8_t *secret,
    size_t secret_len,
    uint64_t counter,
    uint8_t digits,
    char out[9],
    size_t *out_len
);
uint32_t zcrypto_totp(
    const uint8_t *secret,
    size_t secret_len,
    int64_t unix_time,
    uint64_t step,
    uint8_t digits,
    char out[9],
    size_t *out_len
);
uint32_t zcrypto_totp_now(
    const uint8_t *secret,
    size_t secret_len,
    uint64_t step,
    uint8_t digits,
    char out[9],
    size_t *out_len
);
uint32_t zcrypto_verify_totp(
    const uint8_t *secret,
    size_t secret_len,
    const uint8_t *code,
    size_t code_len,
    int64_t unix_time,
    uint64_t step,
    uint8_t digits,
    uint32_t window,
    bool *out_ok
);

/* JWS (HS256 compact) */
zcrypto_bytes_t zcrypto_jws_sign(
    const uint8_t *header,
    size_t header_len,
    const uint8_t *payload,
    size_t payload_len,
    const uint8_t *key,
    size_t key_len,
    uint32_t *out_err
);
zcrypto_jws_verified_t zcrypto_jws_verify(
    const uint8_t *token,
    size_t token_len,
    const uint8_t *key,
    size_t key_len
);

#ifdef __cplusplus
}
#endif

#endif /* ZCRYPTO_H */
