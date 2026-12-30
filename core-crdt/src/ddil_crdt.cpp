/*
 * nibblx-ddil v1.0.0 — Hybrid Logical Clock + Delta-State LWW-Map CRDT + SHA3-256 Merkle Engine
 */
#include "ddil_crdt.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <new>
#include <string>
#include <vector>

namespace {

constexpr uint32_t kDeltaMagic = 0x4E435244u; /* "NCRD" */
constexpr size_t kMaxKeyLen = 1024;
constexpr size_t kMaxValLen = 65536;

/* Standalone FIPS-202 SHA3-256 (Keccak-f[1600]) so core-crdt has zero external dependencies */
constexpr uint64_t kKeccakRC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};
constexpr int kKeccakRot[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
};
constexpr int kKeccakPi[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
};

inline uint64_t rotl64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

void keccak_f1600(uint64_t st[25]) {
    uint64_t bc[5];
    for (int r = 0; r < 24; ++r) {
        for (int i = 0; i < 5; ++i) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; ++i) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; ++i) {
            int j = kKeccakPi[i];
            bc[0] = st[j];
            st[j] = rotl64(t, kKeccakRot[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) bc[i] = st[j + i];
            for (int i = 0; i < 5; ++i) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        st[0] ^= kKeccakRC[r];
    }
}

void sha3_256(const uint8_t* data, size_t len, uint8_t out[32]) {
    uint64_t st[25];
    std::memset(st, 0, sizeof(st));
    constexpr size_t rate = 136;
    size_t off = 0;
    while (len - off >= rate) {
        for (size_t i = 0; i < rate / 8; ++i) {
            uint64_t lane = 0;
            for (int b = 0; b < 8; ++b) {
                lane |= static_cast<uint64_t>(data[off + i * 8 + b]) << (8 * b);
            }
            st[i] ^= lane;
        }
        keccak_f1600(st);
        off += rate;
    }
    uint8_t block[rate];
    std::memset(block, 0, sizeof(block));
    size_t rem = len - off;
    if (rem > 0) std::memcpy(block, data + off, rem);
    block[rem] = 0x06;
    block[rate - 1] |= 0x80;
    for (size_t i = 0; i < rate / 8; ++i) {
        uint64_t lane = 0;
        for (int b = 0; b < 8; ++b) {
            lane |= static_cast<uint64_t>(block[i * 8 + b]) << (8 * b);
        }
        st[i] ^= lane;
    }
    keccak_f1600(st);
    for (int i = 0; i < 4; ++i) {
        for (int b = 0; b < 8; ++b) {
            out[i * 8 + b] = static_cast<uint8_t>((st[i] >> (8 * b)) & 0xFFu);
        }
    }
}

inline void write_be32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
    v.push_back(static_cast<uint8_t>(x & 0xFFu));
}
inline void write_be64(std::vector<uint8_t>& v, uint64_t x) {
    for (int i = 0; i < 8; ++i) {
        v.push_back(static_cast<uint8_t>((x >> (56 - 8 * i)) & 0xFFu));
    }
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

inline int hlc_cmp(const ddil_hlc_t& a, const ddil_hlc_t& b) {
    if (a.physical_ms != b.physical_ms) return (a.physical_ms < b.physical_ms) ? -1 : 1;
    if (a.logical != b.logical) return (a.logical < b.logical) ? -1 : 1;
    if (a.node_id != b.node_id) return (a.node_id < b.node_id) ? -1 : 1;
    return 0;
}

/* Deterministic FNV-1a bucket assignment for a key */
uint8_t key_bucket(const std::string& key) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : key) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return static_cast<uint8_t>(h & (DDIL_CRDT_BUCKETS - 1));
}

struct CrdtEntry {
    ddil_hlc_t ts{};
    uint8_t tombstone = 0;
    std::vector<uint8_t> value;
};

} /* namespace */

struct ddil_crdt_store {
    uint32_t node_id = 0;
    ddil_hlc_t clock{};
    std::map<std::string, CrdtEntry> entries;

    ddil_hlc_t next_local_ts(uint64_t now_ms) {
        if (now_ms > clock.physical_ms) {
            clock.physical_ms = now_ms;
            clock.logical = 0;
        } else {
            clock.logical++;
        }
        clock.node_id = node_id;
        return clock;
    }

    void observe_remote_ts(const ddil_hlc_t& remote, uint64_t now_ms) {
        uint64_t max_phys = std::max({clock.physical_ms, remote.physical_ms, now_ms});
        if (max_phys == clock.physical_ms && max_phys == remote.physical_ms) {
            clock.logical = std::max(clock.logical, remote.logical) + 1;
        } else if (max_phys == clock.physical_ms) {
            clock.logical++;
        } else if (max_phys == remote.physical_ms) {
            clock.physical_ms = remote.physical_ms;
            clock.logical = remote.logical + 1;
        } else {
            clock.physical_ms = now_ms;
            clock.logical = 0;
        }
        clock.node_id = node_id;
    }
};

extern "C" {

ddil_crdt_store_t* ddil_crdt_create(uint32_t node_id) {
    auto* s = new (std::nothrow) ddil_crdt_store();
    if (!s) return nullptr;
    s->node_id = node_id;
    s->clock.node_id = node_id;
    return s;
}

void ddil_crdt_destroy(ddil_crdt_store_t* store) {
    delete store;
}

int ddil_crdt_put(
    ddil_crdt_store_t* store,
    const uint8_t* key, size_t key_len,
    const uint8_t* val, size_t val_len,
    uint64_t now_ms
) {
    if (!store || !key || key_len == 0 || key_len > kMaxKeyLen || val_len > kMaxValLen) return -1;
    if (val_len > 0 && !val) return -1;
    std::string k(reinterpret_cast<const char*>(key), key_len);
    CrdtEntry e;
    e.ts = store->next_local_ts(now_ms);
    e.tombstone = 0;
    if (val_len > 0) e.value.assign(val, val + val_len);
    store->entries[k] = std::move(e);
    return 0;
}

int ddil_crdt_delete(
    ddil_crdt_store_t* store,
    const uint8_t* key, size_t key_len,
    uint64_t now_ms
) {
    if (!store || !key || key_len == 0 || key_len > kMaxKeyLen) return -1;
    std::string k(reinterpret_cast<const char*>(key), key_len);
    CrdtEntry e;
    e.ts = store->next_local_ts(now_ms);
    e.tombstone = 1;
    store->entries[k] = std::move(e);
    return 0;
}

int ddil_crdt_get(
    const ddil_crdt_store_t* store,
    const uint8_t* key, size_t key_len,
    uint8_t* out_val, size_t out_cap, size_t* out_len
) {
    if (!store || !key || key_len == 0) return -1;
    std::string k(reinterpret_cast<const char*>(key), key_len);
    auto it = store->entries.find(k);
    if (it == store->entries.end() || it->second.tombstone) return 0;
    if (out_len) *out_len = it->second.value.size();
    if (out_val) {
        if (out_cap < it->second.value.size()) return -1;
        if (!it->second.value.empty()) {
            std::memcpy(out_val, it->second.value.data(), it->second.value.size());
        }
    }
    return 1;
}

int ddil_crdt_merkle_digest(const ddil_crdt_store_t* store, ddil_merkle_digest_t* out_digest) {
    if (!store || !out_digest) return -1;
    std::vector<uint8_t> bucket_bufs[DDIL_CRDT_BUCKETS];
    /* std::map iterates in strict lexicographical key order => deterministic hash across all nodes! */
    for (const auto& kv : store->entries) {
        uint8_t b = key_bucket(kv.first);
        auto& buf = bucket_bufs[b];
        write_be32(buf, static_cast<uint32_t>(kv.first.size()));
        buf.insert(buf.end(), kv.first.begin(), kv.first.end());
        write_be64(buf, kv.second.ts.physical_ms);
        write_be32(buf, kv.second.ts.logical);
        write_be32(buf, kv.second.ts.node_id);
        buf.push_back(kv.second.tombstone);
        write_be32(buf, static_cast<uint32_t>(kv.second.value.size()));
        buf.insert(buf.end(), kv.second.value.begin(), kv.second.value.end());
    }
    uint8_t root_in[DDIL_CRDT_BUCKETS * DDIL_CRDT_HASH_LEN];
    for (int b = 0; b < DDIL_CRDT_BUCKETS; ++b) {
        sha3_256(bucket_bufs[b].data(), bucket_bufs[b].size(), out_digest->buckets[b]);
        std::memcpy(root_in + b * DDIL_CRDT_HASH_LEN, out_digest->buckets[b], DDIL_CRDT_HASH_LEN);
    }
    sha3_256(root_in, sizeof(root_in), out_digest->root);
    out_digest->entry_count = static_cast<uint32_t>(store->entries.size());
    return 0;
}

uint16_t ddil_crdt_diff_buckets(
    const ddil_merkle_digest_t* local_digest,
    const ddil_merkle_digest_t* remote_digest
) {
    if (!local_digest || !remote_digest) return 0xFFFFu;
    uint16_t mask = 0;
    for (int b = 0; b < DDIL_CRDT_BUCKETS; ++b) {
        if (std::memcmp(local_digest->buckets[b], remote_digest->buckets[b], DDIL_CRDT_HASH_LEN) != 0) {
            mask |= static_cast<uint16_t>(1u << b);
        }
    }
    return mask;
}

size_t ddil_crdt_export_delta(
    const ddil_crdt_store_t* store,
    uint16_t bucket_mask,
    uint8_t* out_buf,
    size_t out_cap
) {
    if (!store) return 0;
    std::vector<uint8_t> buf;
    write_be32(buf, kDeltaMagic);
    uint32_t count = 0;
    for (const auto& kv : store->entries) {
        if (bucket_mask & (1u << key_bucket(kv.first))) count++;
    }
    write_be32(buf, count);
    for (const auto& kv : store->entries) {
        if (!(bucket_mask & (1u << key_bucket(kv.first)))) continue;
        write_be32(buf, static_cast<uint32_t>(kv.first.size()));
        buf.insert(buf.end(), kv.first.begin(), kv.first.end());
        write_be64(buf, kv.second.ts.physical_ms);
        write_be32(buf, kv.second.ts.logical);
        write_be32(buf, kv.second.ts.node_id);
        buf.push_back(kv.second.tombstone);
        write_be32(buf, static_cast<uint32_t>(kv.second.value.size()));
        buf.insert(buf.end(), kv.second.value.begin(), kv.second.value.end());
    }
    if (!out_buf) return buf.size();
    if (out_cap < buf.size()) return 0;
    std::memcpy(out_buf, buf.data(), buf.size());
    return buf.size();
}

int ddil_crdt_merge_delta(
    ddil_crdt_store_t* store,
    const uint8_t* delta_buf,
    size_t delta_len,
    uint64_t now_ms
) {
    if (!store || !delta_buf || delta_len < 8) return -1;
    if (read_be32(delta_buf) != kDeltaMagic) return -1;
    uint32_t count = read_be32(delta_buf + 4);
    if (count > 100000u) return -1;
    size_t off = 8;

    /* Phase 1: Parse and strictly validate entire delta before mutating store or HLC */
    struct ParsedItem {
        std::string key;
        CrdtEntry entry;
    };
    std::vector<ParsedItem> parsed;
    parsed.reserve(count);

    for (uint32_t i = 0; i < count; ++i) {
        if (off + 4 > delta_len) return -1;
        uint32_t klen = read_be32(delta_buf + off); off += 4;
        if (klen == 0 || klen > kMaxKeyLen || off + klen + 21 > delta_len) return -1;
        std::string key(reinterpret_cast<const char*>(delta_buf + off), klen); off += klen;

        ddil_hlc_t ts{};
        ts.physical_ms = read_be64(delta_buf + off); off += 8;
        ts.logical = read_be32(delta_buf + off); off += 4;
        ts.node_id = read_be32(delta_buf + off); off += 4;
        uint8_t tomb = delta_buf[off++];
        if (tomb != 0 && tomb != 1) return -1;
        uint32_t vlen = read_be32(delta_buf + off); off += 4;
        if (vlen > kMaxValLen || off + vlen > delta_len) return -1;
        const uint8_t* vptr = delta_buf + off; off += vlen;

        CrdtEntry e;
        e.ts = ts;
        e.tombstone = tomb;
        if (vlen > 0) e.value.assign(vptr, vptr + vlen);
        parsed.push_back(ParsedItem{std::move(key), std::move(e)});
    }
    if (off != delta_len) return -1;

    /* Phase 2: Atomic commit (guaranteed valid buffer) */
    int updated = 0;
    for (auto& item : parsed) {
        store->observe_remote_ts(item.entry.ts, now_ms);
        auto it = store->entries.find(item.key);
        if (it == store->entries.end() || hlc_cmp(item.entry.ts, it->second.ts) > 0) {
            store->entries[item.key] = std::move(item.entry);
            updated++;
        }
    }
    return updated;
}

uint32_t ddil_crdt_live_count(const ddil_crdt_store_t* store) {
    if (!store) return 0;
    uint32_t n = 0;
    for (const auto& kv : store->entries) {
        if (!kv.second.tombstone) n++;
    }
    return n;
}

} /* extern "C" */
