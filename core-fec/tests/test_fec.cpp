#include "ddil_fec.h"

#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <random>
#include <vector>

int main() {
    /* 1. Test 70% packet loss recovery using Cauchy + Rateless RLNC symbols */
    const uint32_t payload_len = 32768; /* 32 KB bundle */
    const uint16_t sym_size = 512;      /* K = 64 */
    std::vector<uint8_t> payload(payload_len);
    for (uint32_t i = 0; i < payload_len; ++i) {
        payload[i] = static_cast<uint8_t>((i * 131u + 17u) ^ (i >> 3));
    }

    auto* enc = ddil_fec_encoder_create(0xAABBCCDD11223344ULL, payload.data(), payload_len, sym_size);
    assert(enc != nullptr);
    uint16_t k = ddil_fec_encoder_k(enc);
    assert(k == 64);
    size_t pkt_sz = ddil_fec_encoder_packet_size(enc);

    std::mt19937 rng(42);
    std::uniform_real_distribution<double> drop_dist(0.0, 1.0);

    auto t0 = std::chrono::steady_clock::now();
    auto* dec = ddil_fec_decoder_create();
    assert(dec != nullptr);

    std::vector<uint8_t> pkt(pkt_sz);
    uint16_t sent = 0;
    uint16_t received = 0;
    int done = 0;
    for (uint16_t sym_id = 0; sym_id < 600 && !done; ++sym_id) {
        size_t n = ddil_fec_encode_packet(enc, sym_id, pkt.data(), pkt.size());
        assert(n == pkt_sz);
        sent++;
        if (drop_dist(rng) < 0.70) continue;
        received++;
        int rc = ddil_fec_decoder_feed(dec, pkt.data(), pkt.size());
        assert(rc >= 0);
        if (rc == 1) done = 1;
    }
    assert(done == 1);

    std::vector<uint8_t> recovered(payload_len, 0);
    size_t out_n = ddil_fec_decoder_reconstruct(dec, recovered.data(), recovered.size());
    auto t1 = std::chrono::steady_clock::now();
    double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    assert(out_n == payload_len);
    assert(std::memcmp(payload.data(), recovered.data(), payload_len) == 0);
    ddil_fec_decoder_destroy(dec);

    /* 2. Test short-contact checkpoint export -> reboot -> resume -> reconstruct */
    auto* dec_partial = ddil_fec_decoder_create();
    for (uint16_t sym_id = 20; sym_id < 55; ++sym_id) {
        ddil_fec_encode_packet(enc, sym_id, pkt.data(), pkt.size());
        assert(ddil_fec_decoder_feed(dec_partial, pkt.data(), pkt.size()) == 0);
    }
    ddil_fec_status_t st{};
    assert(ddil_fec_decoder_status(dec_partial, &st) == 0);
    assert(st.rank == 35 && st.complete == 0);

    size_t ckpt_sz = ddil_fec_decoder_export(dec_partial, nullptr, 0);
    std::vector<uint8_t> ckpt(ckpt_sz);
    assert(ddil_fec_decoder_export(dec_partial, ckpt.data(), ckpt.size()) == ckpt_sz);
    ddil_fec_decoder_destroy(dec_partial);

    auto* dec_resumed = ddil_fec_decoder_import(ckpt.data(), ckpt.size());
    assert(dec_resumed != nullptr);
    assert(ddil_fec_decoder_status(dec_resumed, &st) == 0);
    assert(st.rank == 35 && st.complete == 0);

    int resumed_done = 0;
    for (uint16_t sym_id = 240; sym_id < 320 && !resumed_done; ++sym_id) {
        ddil_fec_encode_packet(enc, sym_id, pkt.data(), pkt.size());
        int rc = ddil_fec_decoder_feed(dec_resumed, pkt.data(), pkt.size());
        assert(rc >= 0);
        if (rc == 1) resumed_done = 1;
    }
    assert(resumed_done == 1);
    std::fill(recovered.begin(), recovered.end(), 0);
    assert(ddil_fec_decoder_reconstruct(dec_resumed, recovered.data(), recovered.size()) == payload_len);
    assert(std::memcmp(payload.data(), recovered.data(), payload_len) == 0);
    ddil_fec_decoder_destroy(dec_resumed);

    /* 3. Test In-Network RLNC Recoding (Ho et al., IEEE TIT 2006) across 2 partial-rank relays.
     * Relay A only receives 32/64 symbols; Relay B only receives 32/64 different symbols.
     * NEITHER relay can decode the bundle. Both recode over GF(256) and forward to Destination
     * over a 40% lossy second hop. Destination recovers the exact 32 KB bundle. */
    auto* relay_a = ddil_fec_decoder_create();
    auto* relay_b = ddil_fec_decoder_create();
    for (uint16_t sym_id = 0; sym_id < 32; ++sym_id) {
        ddil_fec_encode_packet(enc, sym_id, pkt.data(), pkt.size());
        assert(ddil_fec_decoder_feed(relay_a, pkt.data(), pkt.size()) == 0);
    }
    for (uint16_t sym_id = 64; sym_id < 96; ++sym_id) {
        ddil_fec_encode_packet(enc, sym_id, pkt.data(), pkt.size());
        assert(ddil_fec_decoder_feed(relay_b, pkt.data(), pkt.size()) == 0);
    }
    ddil_fec_status_t st_a{}, st_b{};
    assert(ddil_fec_decoder_status(relay_a, &st_a) == 0 && st_a.rank == 32 && st_a.complete == 0);
    assert(ddil_fec_decoder_status(relay_b, &st_b) == 0 && st_b.rank == 32 && st_b.complete == 0);

    size_t recode_sz = ddil_fec_decoder_recode_packet_size(relay_a);
    size_t expected_recode_sz = static_cast<size_t>(DDIL_FEC_PACKET_HEADER_SIZE) + k + sym_size;
    assert(recode_sz == expected_recode_sz);
    std::vector<uint8_t> rec_pkt(recode_sz);

    auto* dest = ddil_fec_decoder_create();
    int dest_done = 0;
    uint64_t seed_counter = 1;
    for (int round = 0; round < 160 && !dest_done; ++round) {
        const ddil_fec_decoder_t* src_relay = (round % 2 == 0) ? relay_a : relay_b;
        size_t rn = ddil_fec_decoder_recode(src_relay, seed_counter++, rec_pkt.data(), rec_pkt.size());
        assert(rn == recode_sz);
        if (drop_dist(rng) < 0.40) continue; /* 40% loss on hop 2 */
        int rc = ddil_fec_decoder_feed(dest, rec_pkt.data(), rec_pkt.size());
        assert(rc >= 0);
        if (rc == 1) dest_done = 1;
    }
    assert(dest_done == 1);
    std::fill(recovered.begin(), recovered.end(), 0);
    assert(ddil_fec_decoder_reconstruct(dest, recovered.data(), recovered.size()) == payload_len);
    assert(std::memcmp(payload.data(), recovered.data(), payload_len) == 0);
    ddil_fec_decoder_destroy(relay_a);
    ddil_fec_decoder_destroy(relay_b);
    ddil_fec_decoder_destroy(dest);

    /* 4. Verify 1-bit corruption rejection via CRC32C */
    auto* dec_bad = ddil_fec_decoder_create();
    for (uint16_t sym_id = 0; sym_id < k; ++sym_id) {
        ddil_fec_encode_packet(enc, sym_id, pkt.data(), pkt.size());
        if (sym_id == 10) pkt[DDIL_FEC_PACKET_HEADER_SIZE + 5] ^= 0x01;
        ddil_fec_decoder_feed(dec_bad, pkt.data(), pkt.size());
    }
    assert(ddil_fec_decoder_reconstruct(dec_bad, recovered.data(), recovered.size()) == 0);
    ddil_fec_decoder_destroy(dec_bad);

    /* 5. Test Keyed Homomorphic GF(256) MAC across 2-hop RLNC recoding + Byzantine Pollution Attack */
    uint8_t auth_key[DDIL_FEC_AUTH_KEY_SIZE];
    for (size_t i = 0; i < DDIL_FEC_AUTH_KEY_SIZE; ++i) auth_key[i] = static_cast<uint8_t>(0x33u + i * 7u);
    auto* enc_auth = ddil_fec_encoder_create(0x777788889999AAAAULL, payload.data(), payload_len, sym_size);
    assert(ddil_fec_encoder_set_auth_key(enc_auth, auth_key) == 0);
    size_t auth_pkt_sz = ddil_fec_encoder_packet_size(enc_auth);
    assert(auth_pkt_sz == static_cast<size_t>(DDIL_FEC_PACKET_HEADER_SIZE) + sym_size + DDIL_FEC_HMAC_SIZE);
    std::vector<uint8_t> apkt(auth_pkt_sz);

    auto* ra = ddil_fec_decoder_create();
    auto* rb = ddil_fec_decoder_create();
    auto* dst_auth = ddil_fec_decoder_create();
    assert(ddil_fec_decoder_set_auth_key(ra, auth_key) == 0);
    assert(ddil_fec_decoder_set_auth_key(rb, auth_key) == 0);
    assert(ddil_fec_decoder_set_auth_key(dst_auth, auth_key) == 0);

    for (uint16_t sym_id = 0; sym_id < 32; ++sym_id) {
        assert(ddil_fec_encode_packet(enc_auth, sym_id, apkt.data(), apkt.size()) == auth_pkt_sz);
        assert(ddil_fec_decoder_feed(ra, apkt.data(), apkt.size()) == DDIL_FEC_NEED_MORE);
    }
    for (uint16_t sym_id = 64; sym_id < 96; ++sym_id) {
        assert(ddil_fec_encode_packet(enc_auth, sym_id, apkt.data(), apkt.size()) == auth_pkt_sz);
        assert(ddil_fec_decoder_feed(rb, apkt.data(), apkt.size()) == DDIL_FEC_NEED_MORE);
    }

    /* Inject 1-bit polluted packet into Relay A -> MUST return DDIL_FEC_ERR_POLLUTION (-2)! */
    assert(ddil_fec_encode_packet(enc_auth, 100, apkt.data(), apkt.size()) == auth_pkt_sz);
    apkt[DDIL_FEC_PACKET_HEADER_SIZE + 13] ^= 0x04;
    assert(ddil_fec_decoder_feed(ra, apkt.data(), apkt.size()) == DDIL_FEC_ERR_POLLUTION);

    size_t arec_sz = ddil_fec_decoder_recode_packet_size(ra);
    std::vector<uint8_t> arec(arec_sz);
    int auth_done = 0;
    uint64_t aseed = 1;
    int polluted_rejected = 0;
    for (int r = 0; r < 160 && !auth_done; ++r) {
        const ddil_fec_decoder_t* sr = (r % 2 == 0) ? ra : rb;
        assert(ddil_fec_decoder_recode(sr, aseed++, arec.data(), arec.size()) == arec_sz);
        if (r % 5 == 0) {
            /* Byzantine relay injects 1-bit corruption in recoded data or coeff vector */
            arec[DDIL_FEC_PACKET_HEADER_SIZE + (r % k)] ^= 0x80;
            assert(ddil_fec_decoder_feed(dst_auth, arec.data(), arec.size()) == DDIL_FEC_ERR_POLLUTION);
            polluted_rejected++;
            continue;
        }
        int rc = ddil_fec_decoder_feed(dst_auth, arec.data(), arec.size());
        assert(rc >= 0);
        if (rc == DDIL_FEC_COMPLETE) auth_done = 1;
    }
    assert(auth_done == 1 && polluted_rejected >= 10);
    std::fill(recovered.begin(), recovered.end(), 0);
    assert(ddil_fec_decoder_reconstruct(dst_auth, recovered.data(), recovered.size()) == payload_len);
    assert(std::memcmp(payload.data(), recovered.data(), payload_len) == 0);
    /* Forensic regression: checkpoint export -> import preserves Homomorphic MAC tag_rows for post-reboot recoding */
    size_t ckpt_auth_sz = ddil_fec_decoder_export(ra, nullptr, 0);
    std::vector<uint8_t> ckpt_auth(ckpt_auth_sz);
    assert(ddil_fec_decoder_export(ra, ckpt_auth.data(), ckpt_auth.size()) == ckpt_auth_sz);
    ddil_fec_decoder_t* ra_reloaded = ddil_fec_decoder_import(ckpt_auth.data(), ckpt_auth.size());
    assert(ra_reloaded != nullptr);
    assert(ddil_fec_decoder_set_auth_key(ra_reloaded, auth_key) == 0);
    std::vector<uint8_t> ckpt_auth_recode(ddil_fec_decoder_recode_packet_size(ra_reloaded));
    assert(ddil_fec_decoder_recode(ra_reloaded, 9999ULL, ckpt_auth_recode.data(), ckpt_auth_recode.size()) == ckpt_auth_recode.size());
    ddil_fec_decoder_t* verify_dst = ddil_fec_decoder_create();
    assert(ddil_fec_decoder_set_auth_key(verify_dst, auth_key) == 0);
    assert(ddil_fec_decoder_feed(verify_dst, ckpt_auth_recode.data(), ckpt_auth_recode.size()) == DDIL_FEC_NEED_MORE);
    ddil_fec_decoder_destroy(verify_dst);
    ddil_fec_decoder_destroy(ra_reloaded);
    ddil_fec_decoder_destroy(ra);
    ddil_fec_decoder_destroy(rb);
    ddil_fec_decoder_destroy(dst_auth);
    ddil_fec_encoder_destroy(enc_auth);

    ddil_fec_encoder_destroy(enc);

    std::printf(
        "[PASS] core-fec v1.3.0: 32KB (K=%u) 70%% loss (sent=%u, rx=%u, %.2f ms) | checkpoint-resume PASS | 2-hop partial-rank RLNC recoding PASS | Homomorphic GF(256) MAC pollution QUARANTINED | CRC32C tamper REJECTED\n",
        k, sent, received, ms
    );
    return 0;
}
