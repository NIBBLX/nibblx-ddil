/*
 * nibblx-ddil v1.4.0 — Post-Quantum Wire Framing, ML-KEM-1024 KDF, Anti-Replay & Traffic-Shape Padding C ABI
 *
 * Zero external dependencies. Layers over verified FIPS-203 ML-KEM-1024 & NIBBLX-512 SIV AEAD:
 *   - Fixed-size traffic-shape bucket padding (64 / 256 / 512 / 1024 / 1400 bytes)
 *   - Authenticated wire header bound as AAD (prevents header spoofing & priority downgrade)
 *   - O(1) 64-bit sliding-window replay protection (handles out-of-order DDIL delivery)
 *   - Domain-separated SHA3-256 session KDF for live peer-to-peer ML-KEM-1024 handshakes
 *   - POSIX mlock() & volatile zeroization of session secrets
 */
#ifndef DDIL_WIRE_H
#define DDIL_WIRE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DDIL_WIRE_HEADER_SIZE 24
#define DDIL_WIRE_TAG_SIZE 32
#define DDIL_WIRE_KEY_SIZE 32

typedef enum {
    DDIL_MSG_BEACON = 1,
    DDIL_MSG_MERKLE_DIGEST = 2,
    DDIL_MSG_FEC_SYMBOL = 3,
    DDIL_MSG_BUNDLE_ACK = 4,
    DDIL_MSG_P0_ALERT = 5,
    DDIL_MSG_KEM_INIT = 6,
    DDIL_MSG_KEM_RESP = 7,
    DDIL_MSG_GPS_FIX = 8
} ddil_msg_type_t;

typedef struct {
    uint32_t src_node_id;
    uint32_t dst_node_id; /* 0 = broadcast */
    uint64_t seq_no;
    uint8_t msg_type;
    uint8_t priority;     /* 0 = P0 critical .. 3 = P3 bulk */
    uint8_t bearer_id;    /* 0 = high-speed UDP/MANET, 1 = long-range LoRa/HF */
    uint8_t flags;
} ddil_wire_header_t;

typedef struct {
    uint64_t max_seq;
    uint64_t bitmap;
    uint8_t initialized;
} ddil_replay_window_t;

void ddil_replay_init(ddil_replay_window_t* win);

/*
 * Check and advance 64-bit sliding replay window.
 * Returns 1 if fresh (accepted), 0 if replay or too old (dropped).
 */
int ddil_replay_check_and_accept(ddil_replay_window_t* win, uint64_t seq_no);

/*
 * Seal a wire frame with traffic-shape padding + NIBBLX-512 2-pass SIV AEAD.
 * Returns total sealed wire bytes on success, 0 on error.
 */
size_t ddil_wire_seal(
    const uint8_t session_key[DDIL_WIRE_KEY_SIZE],
    const ddil_wire_header_t* hdr,
    const uint8_t* plaintext,
    size_t plaintext_len,
    int pad_to_bucket,
    uint8_t* out_frame,
    size_t out_cap
);

/*
 * Authenticate, decrypt, unpad, and optionally check replay window on a wire frame.
 * If `win != NULL`, replay check is enforced AFTER AEAD authentication succeeds.
 * Returns 0 on success (writes hdr and plaintext_len), -1 on tamper/replay/error.
 */
int ddil_wire_open(
    const uint8_t session_key[DDIL_WIRE_KEY_SIZE],
    ddil_replay_window_t* win,
    const uint8_t* frame,
    size_t frame_len,
    ddil_wire_header_t* out_hdr,
    uint8_t* out_plaintext,
    size_t out_cap,
    size_t* out_plaintext_len
);

/*
 * Derive a symmetric 32-byte per-peer session key from ML-KEM-1024 shared secret,
 * cluster authentication key, session epoch, and canonical (min, max) node IDs.
 * Returns 0 on success, -1 on invalid arguments.
 */
int ddil_wire_derive_session_key(
    const uint8_t cluster_key[DDIL_WIRE_KEY_SIZE],
    const uint8_t kem_shared_secret[DDIL_WIRE_KEY_SIZE],
    uint64_t epoch,
    uint32_t node_a,
    uint32_t node_b,
    uint8_t out_session_key[DDIL_WIRE_KEY_SIZE]
);

/* Run built-in FIPS-202 KATs + FIPS-203 ML-KEM-1024 session key derivation self-check */
int ddil_wire_pq_self_check(void);

#ifdef __cplusplus
}
#endif

#endif /* DDIL_WIRE_H */
