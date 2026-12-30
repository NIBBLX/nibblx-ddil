#include "ddil_crdt.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <vector>

int main() {
    /* 1. Create 5 disconnected nodes with drifted GPS-denied clocks */
    ddil_crdt_store_t* nodes[5];
    for (int i = 0; i < 5; ++i) {
        nodes[i] = ddil_crdt_create(static_cast<uint32_t>(100 + i));
        assert(nodes[i] != nullptr);
    }

    std::mt19937 rng(2026);
    uint64_t base_ms = 1798600000000ULL;

    /* Inject 500 concurrent conflicting writes & deletes across 5 isolated nodes */
    for (int step = 0; step < 500; ++step) {
        int n = rng() % 5;
        int key_id = rng() % 40;
        std::string k = "track:" + std::to_string(key_id);
        /* Deliberately add +/- 30s clock skew per node to test HLC */
        uint64_t skewed_ms = base_ms + static_cast<uint64_t>(step * 10) + static_cast<uint64_t>(n * 7000);
        if (step % 7 == 0) {
            assert(ddil_crdt_delete(nodes[n], reinterpret_cast<const uint8_t*>(k.data()), k.size(), skewed_ms) == 0);
        } else {
            std::string v = "node=" + std::to_string(n) + ",step=" + std::to_string(step);
            assert(ddil_crdt_put(nodes[n],
                                 reinterpret_cast<const uint8_t*>(k.data()), k.size(),
                                 reinterpret_cast<const uint8_t*>(v.data()), v.size(),
                                 skewed_ms) == 0);
        }
    }

    /* 2. Run random pairwise Merkle-diff anti-entropy gossip until convergence */
    int rounds = 0;
    for (int r = 0; r < 60; ++r) {
        int a = rng() % 5;
        int b = rng() % 5;
        if (a == b) continue;
        ddil_merkle_digest_t da{}, db{};
        assert(ddil_crdt_merkle_digest(nodes[a], &da) == 0);
        assert(ddil_crdt_merkle_digest(nodes[b], &db) == 0);
        uint16_t mask = ddil_crdt_diff_buckets(&da, &db);
        if (mask == 0) continue;

        /* Only exchange differing buckets! */
        size_t sz_a = ddil_crdt_export_delta(nodes[a], mask, nullptr, 0);
        std::vector<uint8_t> buf_a(sz_a);
        assert(ddil_crdt_export_delta(nodes[a], mask, buf_a.data(), buf_a.size()) == sz_a);
        assert(ddil_crdt_merge_delta(nodes[b], buf_a.data(), buf_a.size(), base_ms + 90000) >= 0);

        size_t sz_b = ddil_crdt_export_delta(nodes[b], mask, nullptr, 0);
        std::vector<uint8_t> buf_b(sz_b);
        assert(ddil_crdt_export_delta(nodes[b], mask, buf_b.data(), buf_b.size()) == sz_b);
        assert(ddil_crdt_merge_delta(nodes[a], buf_b.data(), buf_b.size(), base_ms + 90000) >= 0);
        rounds++;
    }

    /* Guarantee final ring pass so all 5 have met */
    for (int pass = 0; pass < 2; ++pass) {
        for (int i = 0; i < 5; ++i) {
            int j = (i + 1) % 5;
            ddil_merkle_digest_t di{}, dj{};
            ddil_crdt_merkle_digest(nodes[i], &di);
            ddil_crdt_merkle_digest(nodes[j], &dj);
            uint16_t mask = ddil_crdt_diff_buckets(&di, &dj);
            if (mask != 0) {
                size_t sz = ddil_crdt_export_delta(nodes[i], mask, nullptr, 0);
                std::vector<uint8_t> buf(sz);
                ddil_crdt_export_delta(nodes[i], mask, buf.data(), buf.size());
                ddil_crdt_merge_delta(nodes[j], buf.data(), buf.size(), base_ms + 100000);
            }
        }
    }

    /* 3. Verify 100% bit-identical SHA3-256 Merkle root across all 5 nodes */
    ddil_merkle_digest_t d0{};
    assert(ddil_crdt_merkle_digest(nodes[0], &d0) == 0);
    for (int i = 1; i < 5; ++i) {
        ddil_merkle_digest_t di{};
        assert(ddil_crdt_merkle_digest(nodes[i], &di) == 0);
        assert(std::memcmp(d0.root, di.root, DDIL_CRDT_HASH_LEN) == 0);
        assert(ddil_crdt_diff_buckets(&d0, &di) == 0);
        assert(ddil_crdt_live_count(nodes[i]) == ddil_crdt_live_count(nodes[0]));
    }

    /* 4. Verify bandwidth savings: single-key update only dirties 1 of 16 buckets */
    const char* single_k = "alert:jammer-north";
    const char* single_v = "HIGH_POWER_2400MHZ";
    assert(ddil_crdt_put(nodes[0], reinterpret_cast<const uint8_t*>(single_k), std::strlen(single_k),
                         reinterpret_cast<const uint8_t*>(single_v), std::strlen(single_v),
                         base_ms + 200000) == 0);
    ddil_merkle_digest_t d_after{}, d_peer{};
    ddil_crdt_merkle_digest(nodes[0], &d_after);
    ddil_crdt_merkle_digest(nodes[1], &d_peer);
    uint16_t diff_mask = ddil_crdt_diff_buckets(&d_after, &d_peer);
    int dirty_buckets = __builtin_popcount(diff_mask);
    assert(dirty_buckets == 1);

    /* 5. Verify malformed delta rejection */
    uint8_t bad_buf[12] = {0x4E, 0x43, 0x52, 0x44, 0, 0, 0, 5, 0, 0, 0, 99};
    assert(ddil_crdt_merge_delta(nodes[0], bad_buf, sizeof(bad_buf), base_ms) == -1);

    uint32_t live = ddil_crdt_live_count(nodes[0]);

    /* Verify atomic merge: half-valid, half-truncated delta leaves Merkle root unchanged */
    ddil_merkle_digest_t before_bad{}, after_bad{};
    ddil_crdt_merkle_digest(nodes[0], &before_bad);
    auto* fresh = ddil_crdt_create(999);
    ddil_crdt_put(fresh, reinterpret_cast<const uint8_t*>("atomic_k1"), 9, reinterpret_cast<const uint8_t*>("v1"), 2, base_ms + 999999);
    ddil_crdt_put(fresh, reinterpret_cast<const uint8_t*>("atomic_k2"), 9, reinterpret_cast<const uint8_t*>("v2"), 2, base_ms + 999999);
    size_t dsz = ddil_crdt_export_delta(fresh, 0xFFFFu, nullptr, 0);
    std::vector<uint8_t> dtrunc(dsz);
    ddil_crdt_export_delta(fresh, 0xFFFFu, dtrunc.data(), dtrunc.size());
    assert(ddil_crdt_merge_delta(nodes[0], dtrunc.data(), dtrunc.size() - 3, base_ms + 999999) == -1);
    ddil_crdt_merkle_digest(nodes[0], &after_bad);
    assert(std::memcmp(before_bad.root, after_bad.root, DDIL_CRDT_HASH_LEN) == 0);
    ddil_crdt_destroy(fresh);
    for (int i = 0; i < 5; ++i) ddil_crdt_destroy(nodes[i]);
    std::printf(
        "[PASS] core-crdt v1.3.0: 5-node 500-op drifted-clock convergence PASS (live=%u, gossip_rounds=%d, single-edit dirty_buckets=1/16) | malformed delta REJECTED\n",
        live, rounds
    );
    return 0;
}
