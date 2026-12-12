#ifndef STRONGHOLD_FFI_H
#define STRONGHOLD_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Executes a UTF-8 JSON command against the process-global StrongHold engine.
 * Returns a newly allocated NUL-terminated UTF-8 JSON string that the caller MUST
 * zeroize and free via `stronghold_free_string`.
 */
char *stronghold_dispatch_json(const char *request_utf8);

/**
 * Synchronously wipes and drops all unlocked session keys, active upload streams
 * (shredding uncommitted `.blk` chunks), in-RAM catalog pages, and post-quantum
 * keypairs in < 10 ms.
 */
void stronghold_zeroize_now(void);

/**
 * Zeroizes and frees a C string returned by `stronghold_dispatch_json` or
 * `stronghold_stream_write_chunk`.
 */
void stronghold_free_string(char *ptr);

/**
 * Streams up to 4 MiB (`4,194,304` bytes) of raw binary data into an active upload
 * stream (`0` Base64 expansion, constant RAM up to `2 GiB` files).
 * Returns a newly allocated NUL-terminated UTF-8 JSON string freed via `stronghold_free_string`.
 */
char *stronghold_stream_write_chunk(
    const char *stream_id_utf8,
    const uint8_t *data,
    size_t data_len
);

/**
 * Decrypts a single `.blk` chunk (`<= 4 MiB`) of `item_id_utf8` into a newly allocated
 * binary buffer (`*out_buf`, `*out_len`).
 * Returns `0` on success (`*out_buf` may be NULL if `*out_len == 0`) or `-1` on error.
 * Non-null `*out_buf` MUST be zeroized and freed via `stronghold_free_buffer`.
 */
int32_t stronghold_read_item_chunk(
    const char *item_id_utf8,
    uint32_t chunk_index,
    uint8_t **out_buf,
    size_t *out_len
);

/**
 * Zeroizes and frees a binary buffer allocated by `stronghold_read_item_chunk`.
 */
void stronghold_free_buffer(uint8_t *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* STRONGHOLD_FFI_H */
