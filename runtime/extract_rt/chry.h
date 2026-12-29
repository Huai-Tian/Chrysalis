#ifndef CHRY_H
#define CHRY_H

#include <stddef.h>
#include <stdint.h>

/* The provider must authenticate the entire AAD and ciphertext + 16-byte tag
 * with AES-256-GCM before returning 1. Key storage belongs to the provider. */
typedef int (*chry_gcm_open)(void *ctx, const uint8_t nonce[12],
    const uint8_t *aad, size_t aad_len, const uint8_t *sealed, size_t sealed_len,
    uint8_t *plaintext);

typedef struct {
    const uint8_t *index;
    uint8_t *plaintext;
    size_t size;
    uint32_t count;
} chry_archive;

typedef struct { const uint8_t *bytes; size_t len; } chry_body;

typedef enum {
    CHRY_OK, CHRY_FORMAT, CHRY_AUTH, CHRY_MISSING, CHRY_UNSUPPORTED
} chry_status;

/* Caller owns immutable input and non-overlapping output through chry_close. */
chry_status chry_open(chry_archive *a, const uint8_t *data, size_t len,
    uint8_t *out, size_t capacity, chry_gcm_open provider, void *ctx);
chry_status chry_find(const chry_archive *a, uint32_t dex, uint32_t method, chry_body *body);
void chry_close(chry_archive *a);

/* No ART implementation ships with v1. Integrators must explicitly match
 * the runtime build as well as the API level and own all synchronization. */
typedef struct {
    int (*supports)(int api, const char *runtime_build);
    chry_status (*materialize)(uint32_t dex, uint32_t method, chry_body body);
} chry_adapter;
chry_status chry_request(const chry_archive *a, const chry_adapter *adapter,
    int api, const char *build, uint32_t dex, uint32_t method);
#endif
