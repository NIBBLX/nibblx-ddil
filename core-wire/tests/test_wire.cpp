#include "ddil_wire.h"
#include "tactical_crypto.h"

#include <cassert>
#include <cstdio>
#include <cstring>

int main() {
    /* 1. Verify FIPS-202 KATs + FIPS-203 ML-KEM-1024 session key derivation */
    assert(ddil_wire_pq_self_check() == 0);

    uint8_t ek[TC_MLKEM1024_PK_BYTES], dk[TC_MLKEM1024_SK_BYTES];
    uint8_t ct[TC_MLKEM1024_CT_BYTES], ss_tx[32], ss_rx[32];
    assert(tc_mlkem1024_keygen(ek, dk) == 0);
    assert(tc_mlkem1024_encaps(ek, ct, ss_tx) == 0);
    assert(tc_mlkem1024_decaps(dk, ct, ss_rx) == 0);
    assert(std::memcmp(ss_tx, ss_rx, 32) == 0);

    /* 2. Traffic-shape bucket padding: 12-byte & 50-byte messages produce IDENTICAL wire size! */
    ddil_wire_header_t h1{101, 102, 10, DDIL_MSG_P0_ALERT, 0, 1, 0};
    ddil_wire_header_t h2{101, 102, 11, DDIL_MSG_BEACON, 1, 0, 0};
    uint8_t f1[256], f2[256];
    const char* m1 = "JAMMER_NORTH";
    const char* m2 = "BEACON_SYNC_PAYLOAD_WITH_LONGER_METADATA_BYTES_48B";
    size_t s1 = ddil_wire_seal(ss_tx, &h1, reinterpret_cast<const uint8_t*>(m1), std::strlen(m1), 1, f1, sizeof(f1));
    size_t s2 = ddil_wire_seal(ss_tx, &h2, reinterpret_cast<const uint8_t*>(m2), std::strlen(m2), 1, f2, sizeof(f2));
    assert(s1 == DDIL_WIRE_HEADER_SIZE + DDIL_WIRE_TAG_SIZE + 64);
    assert(s2 == s1); /* Indistinguishable on wire */

    /* 3. Out-of-order open + replay rejection */
    ddil_replay_window_t win{};
    ddil_replay_init(&win);

    ddil_wire_header_t out_h{};
    uint8_t pt[256];
    size_t pt_len = 0;

    /* Receive seq 11 BEFORE seq 10 (out-of-order DDIL delivery) */
    assert(ddil_wire_open(ss_rx, &win, f2, s2, &out_h, pt, sizeof(pt), &pt_len) == 0);
    assert(out_h.seq_no == 11 && pt_len == std::strlen(m2));
    assert(ddil_wire_open(ss_rx, &win, f1, s1, &out_h, pt, sizeof(pt), &pt_len) == 0);
    assert(out_h.seq_no == 10 && pt_len == std::strlen(m1));
    assert(std::memcmp(pt, m1, pt_len) == 0);

    /* Replay seq 10 -> MUST FAIL */
    assert(ddil_wire_open(ss_rx, &win, f1, s1, &out_h, pt, sizeof(pt), &pt_len) == -1);

    /* Tamper priority byte in AAD header -> MUST FAIL */
    ddil_wire_header_t h3{101, 102, 12, DDIL_MSG_P0_ALERT, 0, 0, 0};
    uint8_t f3[256];
    size_t s3 = ddil_wire_seal(ss_tx, &h3, reinterpret_cast<const uint8_t*>(m1), std::strlen(m1), 1, f3, sizeof(f3));
    f3[21] = 3; /* Attempt priority downgrade P0 -> P3 */
    assert(ddil_wire_open(ss_rx, &win, f3, s3, &out_h, pt, sizeof(pt), &pt_len) == -1);

    tc_secure_zero(dk, sizeof(dk));
    tc_secure_zero(ss_tx, sizeof(ss_tx));
    tc_secure_zero(ss_rx, sizeof(ss_rx));

    std::printf(
        "[PASS] core-wire v1.0.0: FIPS-202 KATs + ML-KEM-1024 + NIBBLX-512 SIV | fixed-bucket padding (%zu B) | out-of-order PASS | replay & AAD-downgrade REJECTED\n",
        s1
    );
    return 0;
}
