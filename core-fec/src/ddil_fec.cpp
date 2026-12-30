/*
 * nibblx-ddil v1.3.0 — GF(256) Systematic Cauchy + Rateless RLNC + In-Network Recoding
 *                      + Keyed Homomorphic GF(256) MAC Pollution-Attack Defense
 */
#include "ddil_fec.h"

#include <cstring>
#include <new>
#include <vector>

namespace {

constexpr uint32_t kFecMagic = 0x4E464543u;        /* "NFEC" unauthenticated Cauchy/RLNC */
constexpr uint32_t kRecodeMagic = 0x4E524543u;     /* "NREC" unauthenticated recoded */
constexpr uint32_t kFecAuthMagic = 0x4E464541u;    /* "NFEA" Homomorphic-MAC Cauchy/RLNC */
constexpr uint32_t kRecodeAuthMagic = 0x4E524541u; /* "NREA" Homomorphic-MAC recoded */
constexpr uint32_t kCkptMagic = 0x4E434B50u;       /* "NCKP" decoder checkpoint */

/* GF(2^8) tables over primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D) */
struct Gf256Tables {
    uint8_t mul[256][256];
    uint8_t inv[256];

    Gf256Tables() {
        uint8_t exp_tbl[512];
        uint8_t log_tbl[256];
        std::memset(log_tbl, 0, sizeof(log_tbl));
        uint16_t x = 1;
        for (int i = 0; i < 255; ++i) {
            exp_tbl[i] = static_cast<uint8_t>(x);
            exp_tbl[i + 255] = static_cast<uint8_t>(x);
            log_tbl[x] = static_cast<uint8_t>(i);
            x <<= 1;
            if (x & 0x100u) {
                x ^= 0x11Du;
            }
        }
        exp_tbl[510] = exp_tbl[0];
        exp_tbl[511] = exp_tbl[1];

        for (int a = 0; a < 256; ++a) {
            inv[a] = (a == 0) ? 0 : exp_tbl[255 - log_tbl[a]];
            for (int b = 0; b < 256; ++b) {
                if (a == 0 || b == 0) {
                    mul[a][b] = 0;
                } else {
                    mul[a][b] = exp_tbl[static_cast<int>(log_tbl[a]) + static_cast<int>(log_tbl[b])];
                }
            }
        }
    }
};

const Gf256Tables& gf() {
    static const Gf256Tables tables;
    return tables;
}

inline void gf_mul_add_slice(uint8_t* dst, const uint8_t* src, uint8_t coeff, size_t len) {
    if (coeff == 0) return;
    if (coeff == 1) {
        for (size_t i = 0; i < len; ++i) dst[i] ^= src[i];
        return;
    }
    const uint8_t* row = gf().mul[coeff];
    for (size_t i = 0; i < len; ++i) {
        dst[i] ^= row[src[i]];
    }
}

inline void gf_scale_slice(uint8_t* dst, uint8_t coeff, size_t len) {
    if (coeff == 1) return;
    const uint8_t* row = gf().mul[coeff];
    for (size_t i = 0; i < len; ++i) {
        dst[i] = row[dst[i]];
    }
}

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
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (56 - 8 * i)) & 0xFFu);
    }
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
    for (int i = 0; i < 8; ++i) {
        v = (v << 8) | static_cast<uint64_t>(p[i]);
    }
    return v;
}

inline uint64_t splitmix64(uint64_t& state) {
    uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

/*
 * Keyed Homomorphic GF(256) MAC (Agrawal & Boneh, ACNS 2009):
 * For a packet with coefficient vector c[0..k-1] and payload y[0..sym_sz-1] where y = sum c_i * s_i:
 *   tag[m] = <v_m, y> + <b_m, c>  (all arithmetic in GF(256), m = 0..7 => 64-bit tag)
 * Because both terms are linear in (c, y), ANY linear combination of valid packets
 *   (c', y', tag') = sum w_r * (c_r, y_r, tag_r)
 * satisfies tag'[m] == <v_m, y'> + <b_m, c'> identically!
 * Any 1-bit tamper in y', c', or tag' fails verification with probability 1 - 2^-64
 * BEFORE entering Gauss-Jordan RREF.
 */
void compute_homomorphic_mac(
    const uint8_t auth_key[DDIL_FEC_AUTH_KEY_SIZE],
    uint64_t bundle_id,
    uint16_t k,
    uint16_t sym_sz,
    const uint8_t* coeffs,
    const uint8_t* data,
    uint8_t out_tag[DDIL_FEC_HMAC_SIZE]
) {
    uint64_t k0 = read_be64(auth_key + 0);
    uint64_t k1 = read_be64(auth_key + 8);
    uint64_t k2 = read_be64(auth_key + 16);
    uint64_t k3 = read_be64(auth_key + 24);
    uint64_t base_seed = k0 ^ (k1 * 0x9E3779B97F4A7C15ULL) ^
                         (k2 * 0xBF58476D1CE4E5B9ULL) ^ (k3 * 0x94D049BB133111EBULL) ^
                         bundle_id ^ (static_cast<uint64_t>(k) << 32) ^
                         (static_cast<uint64_t>(sym_sz) << 48);

    const auto& mul = gf().mul;
    for (int m = 0; m < DDIL_FEC_HMAC_SIZE; ++m) {
        uint64_t st_v = base_seed ^ (static_cast<uint64_t>(m + 1) * 0xD6E8FEB86659FD93ULL);
        uint64_t st_b = base_seed ^ (static_cast<uint64_t>(m + 17) * 0xA0761D6478BD642FULL);
        uint8_t acc = 0;
        for (uint16_t j = 0; j < sym_sz; ++j) {
            uint8_t vj = static_cast<uint8_t>(splitmix64(st_v) & 0xFFu);
            acc ^= mul[vj][data[j]];
        }
        for (uint16_t i = 0; i < k; ++i) {
            uint8_t bi = static_cast<uint8_t>(splitmix64(st_b) & 0xFFu);
            acc ^= mul[bi][coeffs[i]];
        }
        out_tag[m] = acc;
    }
}

void generate_coeffs(uint64_t bundle_id, uint16_t k, uint16_t symbol_id, uint8_t* coeffs) {
    std::memset(coeffs, 0, k);
    if (symbol_id < k) {
        coeffs[symbol_id] = 1;
        return;
    }
    if (symbol_id < 255) {
        const auto& inv = gf().inv;
        for (uint16_t j = 0; j < k; ++j) {
            uint8_t denom = static_cast<uint8_t>(symbol_id ^ j);
            coeffs[j] = inv[denom];
        }
        return;
    }
    uint64_t seed = bundle_id ^ (static_cast<uint64_t>(symbol_id) * 0xD6E8FEB86659FD93ULL) ^
                    (static_cast<uint64_t>(k) << 40);
    for (uint16_t j = 0; j < k; ++j) {
        uint8_t c = static_cast<uint8_t>(splitmix64(seed) & 0xFFu);
        if (c == 0) c = static_cast<uint8_t>((j % 255) + 1);
        coeffs[j] = c;
    }
}

} /* namespace */

struct ddil_fec_encoder {
    uint64_t bundle_id = 0;
    uint32_t payload_len = 0;
    uint32_t payload_crc = 0;
    uint16_t k = 0;
    uint16_t symbol_size = 0;
    bool has_auth = false;
    uint8_t auth_key[DDIL_FEC_AUTH_KEY_SIZE] = {};
    std::vector<uint8_t> padded;
};

struct ddil_fec_decoder {
    bool initialized = false;
    bool has_auth = false;
    uint8_t auth_key[DDIL_FEC_AUTH_KEY_SIZE] = {};
    uint64_t bundle_id = 0;
    uint32_t payload_len = 0;
    uint32_t payload_crc = 0;
    uint16_t k = 0;
    uint16_t symbol_size = 0;
    uint16_t rank = 0;
    std::vector<uint8_t> has_pivot;
    std::vector<uint8_t> coeff_rows;
    std::vector<uint8_t> data_rows;
    std::vector<uint8_t> tag_rows; /* k * DDIL_FEC_HMAC_SIZE bytes */
};

extern "C" {

uint32_t ddil_crc32c(const uint8_t* data, size_t len) {
    if (!data && len > 0) return 0;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = static_cast<uint32_t>(-(static_cast<int32_t>(crc & 1u)));
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

ddil_fec_encoder_t* ddil_fec_encoder_create(
    uint64_t bundle_id,
    const uint8_t* payload,
    uint32_t payload_len,
    uint16_t symbol_size
) {
    if (!payload || payload_len == 0 || symbol_size == 0 || symbol_size > DDIL_FEC_MAX_SYMBOL_SIZE) {
        return nullptr;
    }
    uint32_t k32 = (payload_len + symbol_size - 1u) / symbol_size;
    if (k32 == 0 || k32 > DDIL_FEC_MAX_K) {
        return nullptr;
    }
    auto* enc = new (std::nothrow) ddil_fec_encoder();
    if (!enc) return nullptr;
    enc->bundle_id = bundle_id;
    enc->payload_len = payload_len;
    enc->payload_crc = ddil_crc32c(payload, payload_len);
    enc->k = static_cast<uint16_t>(k32);
    enc->symbol_size = symbol_size;
    enc->padded.assign(static_cast<size_t>(enc->k) * symbol_size, 0);
    std::memcpy(enc->padded.data(), payload, payload_len);
    return enc;
}

void ddil_fec_encoder_destroy(ddil_fec_encoder_t* enc) {
    if (enc) {
        volatile uint8_t* p = enc->auth_key;
        for (size_t i = 0; i < DDIL_FEC_AUTH_KEY_SIZE; ++i) p[i] = 0;
        delete enc;
    }
}

int ddil_fec_encoder_set_auth_key(
    ddil_fec_encoder_t* enc,
    const uint8_t auth_key[DDIL_FEC_AUTH_KEY_SIZE]
) {
    if (!enc || !auth_key) return -1;
    std::memcpy(enc->auth_key, auth_key, DDIL_FEC_AUTH_KEY_SIZE);
    enc->has_auth = true;
    return 0;
}

uint16_t ddil_fec_encoder_k(const ddil_fec_encoder_t* enc) {
    return enc ? enc->k : 0;
}

size_t ddil_fec_encoder_packet_size(const ddil_fec_encoder_t* enc) {
    if (!enc) return 0;
    return DDIL_FEC_PACKET_HEADER_SIZE + static_cast<size_t>(enc->symbol_size) +
           (enc->has_auth ? DDIL_FEC_HMAC_SIZE : 0);
}

size_t ddil_fec_encode_packet(
    const ddil_fec_encoder_t* enc,
    uint16_t symbol_id,
    uint8_t* out_packet,
    size_t out_cap
) {
    if (!enc || !out_packet) return 0;
    size_t total = ddil_fec_encoder_packet_size(enc);
    if (out_cap < total) return 0;

    write_be32(out_packet + 0, enc->has_auth ? kFecAuthMagic : kFecMagic);
    write_be64(out_packet + 4, enc->bundle_id);
    write_be32(out_packet + 12, enc->payload_len);
    write_be32(out_packet + 16, enc->payload_crc);
    write_be16(out_packet + 20, enc->k);
    write_be16(out_packet + 22, symbol_id);

    uint8_t coeffs[DDIL_FEC_MAX_K];
    generate_coeffs(enc->bundle_id, enc->k, symbol_id, coeffs);

    uint8_t* sym_out = out_packet + DDIL_FEC_PACKET_HEADER_SIZE;
    if (symbol_id < enc->k) {
        std::memcpy(
            sym_out,
            enc->padded.data() + static_cast<size_t>(symbol_id) * enc->symbol_size,
            enc->symbol_size
        );
    } else {
        std::memset(sym_out, 0, enc->symbol_size);
        for (uint16_t j = 0; j < enc->k; ++j) {
            gf_mul_add_slice(
                sym_out,
                enc->padded.data() + static_cast<size_t>(j) * enc->symbol_size,
                coeffs[j],
                enc->symbol_size
            );
        }
    }

    if (enc->has_auth) {
        uint8_t* tag_out = sym_out + enc->symbol_size;
        compute_homomorphic_mac(
            enc->auth_key, enc->bundle_id, enc->k, enc->symbol_size, coeffs, sym_out, tag_out
        );
    }
    return total;
}

ddil_fec_decoder_t* ddil_fec_decoder_create(void) {
    return new (std::nothrow) ddil_fec_decoder();
}

void ddil_fec_decoder_destroy(ddil_fec_decoder_t* dec) {
    if (dec) {
        volatile uint8_t* p = dec->auth_key;
        for (size_t i = 0; i < DDIL_FEC_AUTH_KEY_SIZE; ++i) p[i] = 0;
        delete dec;
    }
}

int ddil_fec_decoder_set_auth_key(
    ddil_fec_decoder_t* dec,
    const uint8_t auth_key[DDIL_FEC_AUTH_KEY_SIZE]
) {
    if (!dec || !auth_key) return -1;
    std::memcpy(dec->auth_key, auth_key, DDIL_FEC_AUTH_KEY_SIZE);
    dec->has_auth = true;
    return 0;
}

int ddil_fec_decoder_feed(
    ddil_fec_decoder_t* dec,
    const uint8_t* packet,
    size_t packet_len
) {
    if (!dec || !packet || packet_len <= DDIL_FEC_PACKET_HEADER_SIZE) return DDIL_FEC_ERR_INVALID;
    uint32_t magic = read_be32(packet);
    bool is_recoded = (magic == kRecodeMagic || magic == kRecodeAuthMagic);
    bool is_auth = (magic == kFecAuthMagic || magic == kRecodeAuthMagic);
    if (magic != kFecMagic && magic != kRecodeMagic &&
        magic != kFecAuthMagic && magic != kRecodeAuthMagic) {
        return DDIL_FEC_ERR_INVALID;
    }
    /* If decoder requires Homomorphic MAC, reject unauthenticated packets immediately */
    if (dec->has_auth && !is_auth) {
        return DDIL_FEC_ERR_POLLUTION;
    }

    uint64_t bid = read_be64(packet + 4);
    uint32_t plen = read_be32(packet + 12);
    uint32_t pcrc = read_be32(packet + 16);
    uint16_t k = read_be16(packet + 20);
    uint16_t field22 = read_be16(packet + 22);

    if (k == 0 || k > DDIL_FEC_MAX_K) return DDIL_FEC_ERR_INVALID;

    size_t data_off = DDIL_FEC_PACKET_HEADER_SIZE + (is_recoded ? static_cast<size_t>(k) : 0);
    size_t trailer = is_auth ? DDIL_FEC_HMAC_SIZE : 0;
    if (packet_len <= data_off + trailer) return DDIL_FEC_ERR_INVALID;

    size_t sym_sz_raw = packet_len - data_off - trailer;
    if (sym_sz_raw == 0 || sym_sz_raw > DDIL_FEC_MAX_SYMBOL_SIZE) {
        return DDIL_FEC_ERR_INVALID;
    }
    uint16_t sym_sz = static_cast<uint16_t>(sym_sz_raw);
    if (plen == 0 || plen > static_cast<uint32_t>(k) * sym_sz) {
        return DDIL_FEC_ERR_INVALID;
    }

    std::vector<uint8_t> row_c(k, 0);
    if (!is_recoded) {
        generate_coeffs(bid, k, field22, row_c.data());
    } else {
        std::memcpy(row_c.data(), packet + DDIL_FEC_PACKET_HEADER_SIZE, k);
    }
    std::vector<uint8_t> row_d(sym_sz, 0);
    std::memcpy(row_d.data(), packet + data_off, sym_sz);
    uint8_t row_tag[DDIL_FEC_HMAC_SIZE] = {};

    /* Verify Homomorphic GF(256) MAC BEFORE touching the RREF matrix! */
    if (is_auth) {
        std::memcpy(row_tag, packet + data_off + sym_sz, DDIL_FEC_HMAC_SIZE);
        if (dec->has_auth) {
            uint8_t expected[DDIL_FEC_HMAC_SIZE];
            compute_homomorphic_mac(dec->auth_key, bid, k, sym_sz, row_c.data(), row_d.data(), expected);
            uint8_t diff = 0;
            for (int m = 0; m < DDIL_FEC_HMAC_SIZE; ++m) diff |= (expected[m] ^ row_tag[m]);
            if (diff != 0) {
                return DDIL_FEC_ERR_POLLUTION; /* Byzantine / corrupted packet quarantined! */
            }
        }
    }

    if (!dec->initialized) {
        dec->initialized = true;
        dec->bundle_id = bid;
        dec->payload_len = plen;
        dec->payload_crc = pcrc;
        dec->k = k;
        dec->symbol_size = sym_sz;
        dec->rank = 0;
        dec->has_pivot.assign(k, 0);
        dec->coeff_rows.assign(static_cast<size_t>(k) * k, 0);
        dec->data_rows.assign(static_cast<size_t>(k) * sym_sz, 0);
        dec->tag_rows.assign(static_cast<size_t>(k) * DDIL_FEC_HMAC_SIZE, 0);
    } else {
        if (dec->bundle_id != bid || dec->payload_len != plen || dec->payload_crc != pcrc ||
            dec->k != k || dec->symbol_size != sym_sz) {
            return DDIL_FEC_ERR_INVALID;
        }
        if (dec->rank == dec->k) {
            return DDIL_FEC_COMPLETE;
        }
    }

    /* Online Gauss-Jordan elimination over GF(256) — tag_rows transformed identically! */
    for (uint16_t col = 0; col < k; ++col) {
        uint8_t c = row_c[col];
        if (c == 0) continue;
        if (dec->has_pivot[col]) {
            const uint8_t* piv_c = dec->coeff_rows.data() + static_cast<size_t>(col) * k;
            const uint8_t* piv_d = dec->data_rows.data() + static_cast<size_t>(col) * sym_sz;
            const uint8_t* piv_t = dec->tag_rows.data() + static_cast<size_t>(col) * DDIL_FEC_HMAC_SIZE;
            gf_mul_add_slice(row_c.data(), piv_c, c, k);
            gf_mul_add_slice(row_d.data(), piv_d, c, sym_sz);
            gf_mul_add_slice(row_tag, piv_t, c, DDIL_FEC_HMAC_SIZE);
        } else {
            for (uint16_t c2 = static_cast<uint16_t>(col + 1); c2 < k; ++c2) {
                uint8_t f2 = row_c[c2];
                if (f2 != 0 && dec->has_pivot[c2]) {
                    const uint8_t* piv_c2 = dec->coeff_rows.data() + static_cast<size_t>(c2) * k;
                    const uint8_t* piv_d2 = dec->data_rows.data() + static_cast<size_t>(c2) * sym_sz;
                    const uint8_t* piv_t2 = dec->tag_rows.data() + static_cast<size_t>(c2) * DDIL_FEC_HMAC_SIZE;
                    gf_mul_add_slice(row_c.data(), piv_c2, f2, k);
                    gf_mul_add_slice(row_d.data(), piv_d2, f2, sym_sz);
                    gf_mul_add_slice(row_tag, piv_t2, f2, DDIL_FEC_HMAC_SIZE);
                }
            }
            uint8_t inv_c = gf().inv[row_c[col]];
            gf_scale_slice(row_c.data(), inv_c, k);
            gf_scale_slice(row_d.data(), inv_c, sym_sz);
            gf_scale_slice(row_tag, inv_c, DDIL_FEC_HMAC_SIZE);

            for (uint16_t r = 0; r < k; ++r) {
                if (!dec->has_pivot[r]) continue;
                uint8_t* dst_c = dec->coeff_rows.data() + static_cast<size_t>(r) * k;
                uint8_t factor = dst_c[col];
                if (factor != 0) {
                    uint8_t* dst_d = dec->data_rows.data() + static_cast<size_t>(r) * sym_sz;
                    uint8_t* dst_t = dec->tag_rows.data() + static_cast<size_t>(r) * DDIL_FEC_HMAC_SIZE;
                    gf_mul_add_slice(dst_c, row_c.data(), factor, k);
                    gf_mul_add_slice(dst_d, row_d.data(), factor, sym_sz);
                    gf_mul_add_slice(dst_t, row_tag, factor, DDIL_FEC_HMAC_SIZE);
                }
            }

            std::memcpy(dec->coeff_rows.data() + static_cast<size_t>(col) * k, row_c.data(), k);
            std::memcpy(dec->data_rows.data() + static_cast<size_t>(col) * sym_sz, row_d.data(), sym_sz);
            std::memcpy(dec->tag_rows.data() + static_cast<size_t>(col) * DDIL_FEC_HMAC_SIZE, row_tag, DDIL_FEC_HMAC_SIZE);
            dec->has_pivot[col] = 1;
            dec->rank++;
            return (dec->rank == dec->k) ? DDIL_FEC_COMPLETE : DDIL_FEC_NEED_MORE;
        }
    }
    return DDIL_FEC_NEED_MORE;
}

size_t ddil_fec_decoder_recode_packet_size(const ddil_fec_decoder_t* dec) {
    if (!dec || !dec->initialized || dec->rank == 0) return 0;
    return DDIL_FEC_PACKET_HEADER_SIZE + static_cast<size_t>(dec->k) +
           static_cast<size_t>(dec->symbol_size) +
           (dec->has_auth ? DDIL_FEC_HMAC_SIZE : 0);
}

size_t ddil_fec_decoder_recode(
    const ddil_fec_decoder_t* dec,
    uint64_t seed,
    uint8_t* out_packet,
    size_t out_cap
) {
    if (!dec || !dec->initialized || dec->rank == 0 || !out_packet) return 0;
    size_t total = ddil_fec_decoder_recode_packet_size(dec);
    if (out_cap < total) return 0;

    write_be32(out_packet + 0, dec->has_auth ? kRecodeAuthMagic : kRecodeMagic);
    write_be64(out_packet + 4, dec->bundle_id);
    write_be32(out_packet + 12, dec->payload_len);
    write_be32(out_packet + 16, dec->payload_crc);
    write_be16(out_packet + 20, dec->k);
    write_be16(out_packet + 22, dec->rank);

    uint8_t* out_c = out_packet + DDIL_FEC_PACKET_HEADER_SIZE;
    uint8_t* out_d = out_c + dec->k;
    uint8_t* out_t = out_d + dec->symbol_size;
    std::memset(out_c, 0, dec->k);
    std::memset(out_d, 0, dec->symbol_size);
    if (dec->has_auth) {
        std::memset(out_t, 0, DDIL_FEC_HMAC_SIZE);
    }

    uint64_t st = seed ^ (dec->bundle_id * 0x9E3779B97F4A7C15ULL) ^
                  (static_cast<uint64_t>(dec->rank) << 48);
    for (uint16_t r = 0; r < dec->k; ++r) {
        if (!dec->has_pivot[r]) continue;
        uint8_t w = static_cast<uint8_t>(splitmix64(st) & 0xFFu);
        if (w == 0) w = static_cast<uint8_t>((r % 255) + 1);
        const uint8_t* piv_c = dec->coeff_rows.data() + static_cast<size_t>(r) * dec->k;
        const uint8_t* piv_d = dec->data_rows.data() + static_cast<size_t>(r) * dec->symbol_size;
        gf_mul_add_slice(out_c, piv_c, w, dec->k);
        gf_mul_add_slice(out_d, piv_d, w, dec->symbol_size);
        if (dec->has_auth) {
            const uint8_t* piv_t = dec->tag_rows.data() + static_cast<size_t>(r) * DDIL_FEC_HMAC_SIZE;
            gf_mul_add_slice(out_t, piv_t, w, DDIL_FEC_HMAC_SIZE);
        }
    }
    return total;
}

int ddil_fec_decoder_status(const ddil_fec_decoder_t* dec, ddil_fec_status_t* out_status) {
    if (!dec || !out_status || !dec->initialized) return -1;
    out_status->bundle_id = dec->bundle_id;
    out_status->payload_len = dec->payload_len;
    out_status->payload_crc32c = dec->payload_crc;
    out_status->k = dec->k;
    out_status->symbol_size = dec->symbol_size;
    out_status->rank = dec->rank;
    out_status->complete = (dec->rank == dec->k) ? 1 : 0;
    return 0;
}

size_t ddil_fec_decoder_reconstruct(
    const ddil_fec_decoder_t* dec,
    uint8_t* out_payload,
    size_t out_cap
) {
    if (!dec || !out_payload || !dec->initialized || dec->rank != dec->k) return 0;
    if (out_cap < dec->payload_len) return 0;

    std::memcpy(out_payload, dec->data_rows.data(), dec->payload_len);
    uint32_t actual_crc = ddil_crc32c(out_payload, dec->payload_len);
    if (actual_crc != dec->payload_crc) {
        std::memset(out_payload, 0, dec->payload_len);
        return 0;
    }
    return dec->payload_len;
}

size_t ddil_fec_decoder_export(
    const ddil_fec_decoder_t* dec,
    uint8_t* out_buf,
    size_t out_cap
) {
    if (!dec || !dec->initialized) return 0;
    size_t header_sz = 28;
    size_t piv_sz = dec->k;
    size_t coeff_sz = static_cast<size_t>(dec->k) * dec->k;
    size_t data_sz = static_cast<size_t>(dec->k) * dec->symbol_size;
    size_t tag_sz = dec->has_auth ? (static_cast<size_t>(dec->k) * DDIL_FEC_HMAC_SIZE) : 0;
    size_t total = header_sz + piv_sz + coeff_sz + data_sz + tag_sz;
    if (!out_buf) return total;
    if (out_cap < total) return 0;

    write_be32(out_buf + 0, kCkptMagic);
    write_be64(out_buf + 4, dec->bundle_id);
    write_be32(out_buf + 12, dec->payload_len);
    write_be32(out_buf + 16, dec->payload_crc);
    write_be16(out_buf + 20, dec->k);
    write_be16(out_buf + 22, dec->symbol_size);
    write_be16(out_buf + 24, dec->rank);
    write_be16(out_buf + 26, dec->has_auth ? 1u : 0u);

    size_t off = header_sz;
    std::memcpy(out_buf + off, dec->has_pivot.data(), piv_sz); off += piv_sz;
    std::memcpy(out_buf + off, dec->coeff_rows.data(), coeff_sz); off += coeff_sz;
    std::memcpy(out_buf + off, dec->data_rows.data(), data_sz); off += data_sz;
    if (tag_sz > 0) {
        std::memcpy(out_buf + off, dec->tag_rows.data(), tag_sz);
    }
    return total;
}

ddil_fec_decoder_t* ddil_fec_decoder_import(const uint8_t* buf, size_t buf_len) {
    if (!buf || buf_len < 28) return nullptr;
    if (read_be32(buf) != kCkptMagic) return nullptr;

    uint64_t bid = read_be64(buf + 4);
    uint32_t plen = read_be32(buf + 12);
    uint32_t pcrc = read_be32(buf + 16);
    uint16_t k = read_be16(buf + 20);
    uint16_t sym_sz = read_be16(buf + 22);
    uint16_t rank = read_be16(buf + 24);
    uint16_t flags = read_be16(buf + 26);
    if (flags != 0 && flags != 1) return nullptr;
    bool has_tags = (flags == 1);

    if (k == 0 || k > DDIL_FEC_MAX_K || sym_sz == 0 || sym_sz > DDIL_FEC_MAX_SYMBOL_SIZE || rank > k) {
        return nullptr;
    }
    if (plen == 0 || plen > static_cast<uint32_t>(k) * sym_sz) {
        return nullptr;
    }
    size_t tag_sz = has_tags ? (static_cast<size_t>(k) * DDIL_FEC_HMAC_SIZE) : 0;
    size_t expected = 28 + static_cast<size_t>(k) + static_cast<size_t>(k) * k +
                      static_cast<size_t>(k) * sym_sz + tag_sz;
    if (buf_len != expected) return nullptr;

    auto* dec = new (std::nothrow) ddil_fec_decoder();
    if (!dec) return nullptr;
    dec->initialized = true;
    dec->bundle_id = bid;
    dec->payload_len = plen;
    dec->payload_crc = pcrc;
    dec->k = k;
    dec->symbol_size = sym_sz;
    dec->rank = rank;

    size_t off = 28;
    dec->has_pivot.assign(buf + off, buf + off + k); off += k;
    uint16_t counted_rank = 0;
    for (uint8_t p : dec->has_pivot) {
        if (p != 0 && p != 1) { delete dec; return nullptr; }
        counted_rank += p;
    }
    if (counted_rank != rank) { delete dec; return nullptr; }

    size_t coeff_sz = static_cast<size_t>(k) * k;
    size_t data_sz = static_cast<size_t>(k) * sym_sz;
    dec->coeff_rows.assign(buf + off, buf + off + coeff_sz); off += coeff_sz;
    dec->data_rows.assign(buf + off, buf + off + data_sz); off += data_sz;
    if (has_tags) {
        dec->tag_rows.assign(buf + off, buf + off + tag_sz);
    } else {
        dec->tag_rows.assign(static_cast<size_t>(k) * DDIL_FEC_HMAC_SIZE, 0);
    }
    return dec;
}

} /* extern "C" */
