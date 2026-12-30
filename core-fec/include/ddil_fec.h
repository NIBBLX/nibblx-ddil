/*
 * nibblx-ddil v1.3.0 — GF(256) Systematic Cauchy + Rateless RLNC + In-Network Recoding
 *                      + Homomorphic GF(256) Pollution-Attack Defense C ABI
 *
 * Zero external dependencies. Supports:
 *   - MDS Cauchy matrix repair symbols (exact K-of-N recovery for symbol_id < 255)
 *   - Rateless RLNC extension (unlimited repair stream for symbol_id >= 255)
 *   - In-network RLNC recoding from partial-rank decoders (Ho et al., IEEE TIT 2006)
 *   - 8-byte Keyed Homomorphic GF(256) MAC (Agrawal & Boneh, ACNS 2009) verifying every
 *     NFEC / NREC packet BEFORE RREF insertion to block Byzantine pollution attacks
 *   - Incremental online Gauss-Jordan RREF decoder
 *   - Binary checkpoint export/import for short-contact & reboot resume
 *   - End-to-end CRC32C payload integrity verification
 */
#ifndef DDIL_FEC_H
#define DDIL_FEC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DDIL_FEC_MAX_K 128
#define DDIL_FEC_MAX_SYMBOL_SIZE 1400
#define DDIL_FEC_PACKET_HEADER_SIZE 24
#define DDIL_FEC_HMAC_SIZE 8
#define DDIL_FEC_AUTH_KEY_SIZE 32

/* Return codes for ddil_fec_decoder_feed */
#define DDIL_FEC_COMPLETE 1
#define DDIL_FEC_NEED_MORE 0
#define DDIL_FEC_ERR_INVALID (-1)
#define DDIL_FEC_ERR_POLLUTION (-2)

typedef struct ddil_fec_encoder ddil_fec_encoder_t;
typedef struct ddil_fec_decoder ddil_fec_decoder_t;

typedef struct {
    uint64_t bundle_id;
    uint32_t payload_len;
    uint32_t payload_crc32c;
    uint16_t k;
    uint16_t symbol_size;
    uint16_t rank;
    uint16_t complete;
} ddil_fec_status_t;

/* Compute IEEE/Castagnoli CRC32C */
uint32_t ddil_crc32c(const uint8_t* data, size_t len);

/* Create an encoder for a payload (1 <= payload_len <= DDIL_FEC_MAX_K * symbol_size) */
ddil_fec_encoder_t* ddil_fec_encoder_create(
    uint64_t bundle_id,
    const uint8_t* payload,
    uint32_t payload_len,
    uint16_t symbol_size
);
void ddil_fec_encoder_destroy(ddil_fec_encoder_t* enc);

/*
 * Enable 8-byte Keyed Homomorphic GF(256) MAC on emitted packets (magic "NFEA").
 * Preserved homomorphically across multi-hop partial-rank NREC recoding (magic "NREA").
 */
int ddil_fec_encoder_set_auth_key(
    ddil_fec_encoder_t* enc,
    const uint8_t auth_key[DDIL_FEC_AUTH_KEY_SIZE]
);

/* Query K (number of source symbols) and packet size */
uint16_t ddil_fec_encoder_k(const ddil_fec_encoder_t* enc);
size_t ddil_fec_encoder_packet_size(const ddil_fec_encoder_t* enc);

/* Emit a wire packet for `symbol_id` */
size_t ddil_fec_encode_packet(
    const ddil_fec_encoder_t* enc,
    uint16_t symbol_id,
    uint8_t* out_packet,
    size_t out_cap
);

/* Incremental stateful decoder */
ddil_fec_decoder_t* ddil_fec_decoder_create(void);
void ddil_fec_decoder_destroy(ddil_fec_decoder_t* dec);

/*
 * Require and verify 8-byte Homomorphic GF(256) MAC on every incoming packet BEFORE RREF.
 * Any tampered data, coefficient vector, or tag returns DDIL_FEC_ERR_POLLUTION (-2)
 * without modifying the decoder's RREF basis.
 */
int ddil_fec_decoder_set_auth_key(
    ddil_fec_decoder_t* dec,
    const uint8_t auth_key[DDIL_FEC_AUTH_KEY_SIZE]
);

/*
 * Feed one wire packet ("NFEC", "NREC", or authenticated "NFEA"/"NREA") into the decoder.
 * Returns:
 *   1 = bundle is now complete
 *   0 = accepted / duplicate / dependent, still needs more symbols
 *  -1 = invalid packet or bundle mismatch
 *  -2 = Homomorphic MAC pollution detected (packet quarantined, RREF untouched)
 */
int ddil_fec_decoder_feed(
    ddil_fec_decoder_t* dec,
    const uint8_t* packet,
    size_t packet_len
);

/* In-Network RLNC Recoding (Ho et al., IEEE TIT 2006) — preserves Homomorphic MAC if enabled */
size_t ddil_fec_decoder_recode_packet_size(const ddil_fec_decoder_t* dec);
size_t ddil_fec_decoder_recode(
    const ddil_fec_decoder_t* dec,
    uint64_t seed,
    uint8_t* out_packet,
    size_t out_cap
);

/* Inspect current decoder progress */
int ddil_fec_decoder_status(const ddil_fec_decoder_t* dec, ddil_fec_status_t* out_status);

/* Reconstruct exact original payload once complete == 1 and verify CRC32C */
size_t ddil_fec_decoder_reconstruct(
    const ddil_fec_decoder_t* dec,
    uint8_t* out_payload,
    size_t out_cap
);

/* Serialize/deserialize partial decoder state for short-contact / reboot resume */
size_t ddil_fec_decoder_export(
    const ddil_fec_decoder_t* dec,
    uint8_t* out_buf,
    size_t out_cap
);
ddil_fec_decoder_t* ddil_fec_decoder_import(
    const uint8_t* buf,
    size_t buf_len
);

#ifdef __cplusplus
}
#endif

#endif /* DDIL_FEC_H */
