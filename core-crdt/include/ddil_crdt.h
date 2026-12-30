/*
 * nibblx-ddil v1.0.0 — Hybrid Logical Clock + Delta-State LWW-Map CRDT + Merkle Anti-Entropy C ABI
 *
 * Zero external dependencies. Supports:
 *   - Hybrid Logical Clock (physical_ms, logical, node_id) for GPS-denied clock-drift resilience
 *   - Commutative, associative, idempotent LWW-Element-Map with tombstone deletions
 *   - 16-bucket SHA3-256 Merkle tree digest for bandwidth-efficient delta sync
 *   - Bounds-checked binary delta serialization & bucket-filtered export
 */
#ifndef DDIL_CRDT_H
#define DDIL_CRDT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DDIL_CRDT_BUCKETS 16
#define DDIL_CRDT_HASH_LEN 32

typedef struct ddil_crdt_store ddil_crdt_store_t;

typedef struct {
    uint64_t physical_ms;
    uint32_t logical;
    uint32_t node_id;
} ddil_hlc_t;

typedef struct {
    uint8_t root[DDIL_CRDT_HASH_LEN];
    uint8_t buckets[DDIL_CRDT_BUCKETS][DDIL_CRDT_HASH_LEN];
    uint32_t entry_count;
} ddil_merkle_digest_t;

ddil_crdt_store_t* ddil_crdt_create(uint32_t node_id);
void ddil_crdt_destroy(ddil_crdt_store_t* store);

/* Local put / delete (advances HLC using local wall clock physical_ms) */
int ddil_crdt_put(
    ddil_crdt_store_t* store,
    const uint8_t* key, size_t key_len,
    const uint8_t* val, size_t val_len,
    uint64_t now_ms
);
int ddil_crdt_delete(
    ddil_crdt_store_t* store,
    const uint8_t* key, size_t key_len,
    uint64_t now_ms
);

/* Local get: returns 1 if live value found (writes val_len), 0 if missing/deleted, -1 on error */
int ddil_crdt_get(
    const ddil_crdt_store_t* store,
    const uint8_t* key, size_t key_len,
    uint8_t* out_val, size_t out_cap, size_t* out_len
);

/* Compute deterministic 16-bucket SHA3-256 Merkle digest + global state root */
int ddil_crdt_merkle_digest(const ddil_crdt_store_t* store, ddil_merkle_digest_t* out_digest);

/* Compute bitmask of buckets (bit i = 1 if bucket i differs between local and remote) */
uint16_t ddil_crdt_diff_buckets(
    const ddil_merkle_digest_t* local_digest,
    const ddil_merkle_digest_t* remote_digest
);

/*
 * Export entries belonging to buckets selected by `bucket_mask` (0xFFFF = all buckets).
 * Pass out_buf == NULL to query required byte size.
 */
size_t ddil_crdt_export_delta(
    const ddil_crdt_store_t* store,
    uint16_t bucket_mask,
    uint8_t* out_buf,
    size_t out_cap
);

/*
 * Merge a binary delta buffer into `store`.
 * Returns number of entries applied/updated (>= 0), or -1 on malformed input.
 */
int ddil_crdt_merge_delta(
    ddil_crdt_store_t* store,
    const uint8_t* delta_buf,
    size_t delta_len,
    uint64_t now_ms
);

uint32_t ddil_crdt_live_count(const ddil_crdt_store_t* store);

#ifdef __cplusplus
}
#endif

#endif /* DDIL_CRDT_H */
