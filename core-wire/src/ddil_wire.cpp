/*
 * nibblx-ddil v1.2.0 — Post-Quantum Wire Framing, ML-KEM-1024 KDF, Anti-Replay & Traffic-Shape Padding
 */
#include "ddil_wire.h"
#include "tactical_crypto.h"

#include <cstring>
#include <vector>

namespace {

constexpr uint32_t kWireMagic = 0x4E44574Cu; /* "NDWL" */

inline void write_be16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}
inline void write_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}
inline void write_be64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (56 - 8 * i)) & 0xFFu);
}
inline uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
inline uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}
inline uint64_t read_be64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<uint64_t>(p[i]);
    return v;
}

size_t pick_padded_size(size_t raw_len, int pad_to_bucket) {
    size_t needed = raw_len + 2; /* 2-byte inner plaintext length */
    if (!pad_to_bucket) return needed;
    constexpr size_t kBuckets[] = {64, 256, 512, 1024, 1400};
    for (size_t b : kBuckets) {
        if (needed <= b) return b;
    }
    /* Round up to next 256-byte multiple for large bundles / ML-KEM payloads */
    return ((needed + 255) / 256) * 256;
}

} /* namespace */

extern "C" {

void ddil_replay_init(ddil_replay_window_t* win) {
    if (!win) return;
    win->max_seq = 0;
    win->bitmap = 0;
    win->initialized = 0;
}

int ddil_replay_check_and_accept(ddil_replay_window_t* win, uint64_t seq_no) {
    if (!win || seq_no == 0) return 0;
    if (!win->initialized) {
        win->initialized = 1;
        win->max_seq = seq_no;
        win->bitmap = 1ULL;
        return 1;
    }
    if (seq_no > win->max_seq) {
        uint64_t shift = seq_no - win->max_seq;
        if (shift >= 64) {
            win->bitmap = 1ULL;
        } else {
            win->bitmap = (win->bitmap << shift) | 1ULL;
        }
        win->max_seq = seq_no;
        return 1;
    }
    uint64_t diff = win->max_seq - seq_no;
    if (diff >= 64) return 0; /* Too old */
    uint64_t bit = 1ULL << diff;
    if (win->bitmap & bit) return 0; /* Replay detected */
    win->bitmap |= bit;
    return 1;
}

size_t ddil_wire_seal(
    const uint8_t session_key[DDIL_WIRE_KEY_SIZE],
    const ddil_wire_header_t* hdr,
    const uint8_t* plaintext,
    size_t plaintext_len,
    int pad_to_bucket,
    uint8_t* out_frame,
    size_t out_cap
) {
    if (!session_key || !hdr || !out_frame || plaintext_len > 65000) return 0;
    if (plaintext_len > 0 && !plaintext) return 0;

    size_t padded_len = pick_padded_size(plaintext_len, pad_to_bucket);
    size_t total = DDIL_WIRE_HEADER_SIZE + DDIL_WIRE_TAG_SIZE + padded_len;
    if (out_cap < total) return 0;

    /* 24-byte wire header (bound as SIV AAD) */
    write_be32(out_frame + 0, kWireMagic);
    write_be32(out_frame + 4, hdr->src_node_id);
    write_be32(out_frame + 8, hdr->dst_node_id);
    write_be64(out_frame + 12, hdr->seq_no);
    out_frame[20] = hdr->msg_type;
    out_frame[21] = hdr->priority;
    out_frame[22] = hdr->bearer_id;
    out_frame[23] = hdr->flags;

    std::vector<uint8_t> inner(padded_len, 0);
    write_be16(inner.data(), static_cast<uint16_t>(plaintext_len));
    if (plaintext_len > 0) {
        std::memcpy(inner.data() + 2, plaintext, plaintext_len);
    }

    uint8_t* tag_out = out_frame + DDIL_WIRE_HEADER_SIZE;
    uint8_t* ct_out = tag_out + DDIL_WIRE_TAG_SIZE;
    int rc = tc_siv_seal(
        session_key,
        out_frame, DDIL_WIRE_HEADER_SIZE,
        inner.data(), inner.size(),
        ct_out, tag_out
    );
    tc_secure_zero(inner.data(), inner.size());
    return (rc == 0) ? total : 0;
}

int ddil_wire_open(
    const uint8_t session_key[DDIL_WIRE_KEY_SIZE],
    ddil_replay_window_t* win,
    const uint8_t* frame,
    size_t frame_len,
    ddil_wire_header_t* out_hdr,
    uint8_t* out_plaintext,
    size_t out_cap,
    size_t* out_plaintext_len
) {
    if (!session_key || !frame || !out_hdr || !out_plaintext_len) return -1;
    if (frame_len < DDIL_WIRE_HEADER_SIZE + DDIL_WIRE_TAG_SIZE + 2) return -1;
    if (read_be32(frame) != kWireMagic) return -1;

    ddil_wire_header_t hdr{};
    hdr.src_node_id = read_be32(frame + 4);
    hdr.dst_node_id = read_be32(frame + 8);
    hdr.seq_no = read_be64(frame + 12);
    hdr.msg_type = frame[20];
    hdr.priority = frame[21];
    hdr.bearer_id = frame[22];
    hdr.flags = frame[23];

    size_t ct_len = frame_len - DDIL_WIRE_HEADER_SIZE - DDIL_WIRE_TAG_SIZE;
    const uint8_t* tag_in = frame + DDIL_WIRE_HEADER_SIZE;
    const uint8_t* ct_in = tag_in + DDIL_WIRE_TAG_SIZE;

    std::vector<uint8_t> inner(ct_len, 0);
    int rc = tc_siv_open(
        session_key,
        frame, DDIL_WIRE_HEADER_SIZE,
        ct_in, ct_len,
        tag_in,
        inner.data()
    );
    if (rc != 0) {
        tc_secure_zero(inner.data(), inner.size());
        return -1;
    }

    uint16_t plen = read_be16(inner.data());
    if (static_cast<size_t>(plen) + 2 > ct_len) {
        tc_secure_zero(inner.data(), inner.size());
        return -1;
    }
    /* Verify canonical zero padding bytes to prevent covert-channel padding malleability */
    uint8_t pad_or = 0;
    for (size_t i = static_cast<size_t>(plen) + 2; i < ct_len; ++i) {
        pad_or |= inner[i];
    }
    if (pad_or != 0) {
        tc_secure_zero(inner.data(), inner.size());
        return -1;
    }
    /* Validate caller output buffer BEFORE advancing replay window */
    if (plen > 0 && (!out_plaintext || out_cap < plen)) {
        tc_secure_zero(inner.data(), inner.size());
        return -1;
    }
    /* Check replay window ONLY after AEAD auth, padding, and output capacity all pass */
    if (win && !ddil_replay_check_and_accept(win, hdr.seq_no)) {
        tc_secure_zero(inner.data(), inner.size());
        return -1;
    }

    *out_hdr = hdr;
    *out_plaintext_len = plen;
    if (plen > 0) {
        std::memcpy(out_plaintext, inner.data() + 2, plen);
    }
    tc_secure_zero(inner.data(), inner.size());
    return 0;
}

int ddil_wire_derive_session_key(
    const uint8_t cluster_key[DDIL_WIRE_KEY_SIZE],
    const uint8_t kem_shared_secret[DDIL_WIRE_KEY_SIZE],
    uint64_t epoch,
    uint32_t node_a,
    uint32_t node_b,
    uint8_t out_session_key[DDIL_WIRE_KEY_SIZE]
) {
    if (!cluster_key || !kem_shared_secret || !out_session_key) return -1;
    static const uint8_t kDomain[32] = {
        'N','I','B','B','L','X','-','D','D','I','L','-','M','L','K','E',
        'M','1','0','2','4','-','S','E','S','S','I','O','N','-','V','1'
    };
    uint32_t lo = (node_a < node_b) ? node_a : node_b;
    uint32_t hi = (node_a < node_b) ? node_b : node_a;

    uint8_t buf[32 + 32 + 32 + 8 + 4 + 4];
    std::memcpy(buf + 0, kDomain, 32);
    std::memcpy(buf + 32, cluster_key, 32);
    std::memcpy(buf + 64, kem_shared_secret, 32);
    write_be64(buf + 96, epoch);
    write_be32(buf + 104, lo);
    write_be32(buf + 108, hi);

    tc_sha3_256(buf, sizeof(buf), out_session_key);
    tc_secure_zero(buf, sizeof(buf));
    return 0;
}

int ddil_wire_pq_self_check(void) {
    if (tc_crypto_nist_kat() != 0) return -1;
    uint8_t ek[TC_MLKEM1024_PK_BYTES];
    uint8_t dk[TC_MLKEM1024_SK_BYTES];
    uint8_t ct[TC_MLKEM1024_CT_BYTES];
    uint8_t ss1[TC_MLKEM1024_SS_BYTES];
    uint8_t ss2[TC_MLKEM1024_SS_BYTES];
    if (tc_mlkem1024_keygen(ek, dk) != 0) return -1;
    if (tc_mlkem1024_check_ek(ek) != 0) return -1;
    if (tc_mlkem1024_encaps(ek, ct, ss1) != 0) return -1;
    if (tc_mlkem1024_decaps(dk, ct, ss2) != 0) return -1;
    int match = (std::memcmp(ss1, ss2, TC_MLKEM1024_SS_BYTES) == 0) ? 0 : -1;
    tc_secure_zero(dk, sizeof(dk));
    tc_secure_zero(ss1, sizeof(ss1));
    tc_secure_zero(ss2, sizeof(ss2));
    return match;
}

} /* extern "C" */
