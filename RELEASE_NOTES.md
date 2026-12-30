# nibblx-ddil v1.4.2

Zero-dependency DDIL (Denied, Disrupted, Intermittent, Limited) mesh and state sync engine written in pure C++20 (`core-fec`, `core-crdt`, `core-wire`) and `std`-only Rust (`ddild`).

- **0 external Rust crates** (`Cargo.toml` has no `[dependencies]`)
- **0 third-party C/C++ libraries**
- **0 compiler warnings** (`-std=c++20 -O3 -Wall -Wextra -Werror -Wpedantic -Wshadow`, `RUSTFLAGS="-D warnings"`)
- **ASan + UBSan clean** across all three C++20 static libraries
- **CycloneDX 1.5 SBOM** included (`docs/sbom-cyclonedx.json`)

## Highlights in v1.4.2

- **Partner-Only Encrypted GPS Module (`ddild/src/gps.rs`)**: NMEA-0183 `$GPGGA`/`$GNRMC` parser with strict XOR checksum verification, optional Linux serial GPS receiver (`--gps-serial`, `--gps-baud`), and `PartnerGpsVault` (`--gps-partners`) sealing `DDIL_MSG_GPS_FIX` (`120 B <= 200 B` LoRa MTU) exclusively under each authorized partner's pairwise FIPS-203 ML-KEM-1024 session key (intermediate relays and `cluster_key` holders cannot decrypt).
- **Byzantine RLNC Pollution-Attack Quarantine (`core-fec`)**: 8-byte Keyed Homomorphic `GF(256)` MAC (`NFEA`/`NREA`, Agrawal & Boneh ACNS 2009) verified before Gauss-Jordan RREF insertion (`DDIL_FEC_ERR_POLLUTION = -2`) and preserved across multi-hop partial-rank recoding.
- **Atomic Two-Phase CRDT Delta Merge (`core-crdt`)**: Full buffer validation before committing entries or advancing the Hybrid Logical Clock.
- **Memory Hygiene & Crash Durability (`ddild/src/store.rs`)**: `Drop` zeroization for `seal_key`, zeroization of decrypted buffers, and parent-directory `fsync` after atomic rename.
- **Linux POSIX UART LoRa KISS Adapter (`ddild/src/serial_kiss.rs`)**: Explicit `9600`/`57600`/`115200` baud configuration via `--lora-baud` with strict `200 B` LoRa 865 MHz MTU enforcement.
- **Live Anti-Entropy & ML-KEM-1024 Routing (`ddild/src/main.rs`)**: Live `DDIL_MSG_MERKLE_DIGEST` delta sync, Homomorphic FEC MAC protection, and peer ML-KEM-1024 session-key routing for unicast queued bundles.

## Verified 10/10 Live Chaos & Comparative Proofs

| Proof | Scenario | Verified Result |
|---|---|---|
| **Proof 1** | 16 KB (`K=32`) UDP loss (`0% / 30% / 50% / 70%`) | `100%` recovery at all loss rates (`0.97 ms` to `1.94 ms`) |
| **Proof 2** | 5-node 3-way partition-heal + `60%` UDP loss | Identical SHA3-256 CRDT root in `2.76 ms` (`88` FEC pkts) |
| **Proof 3** | 32 KB (`K=64`) hard reboot (`SIGKILL`) checkpoint resume | Reloaded rank `32/64` -> completed in `32` repair symbols (`0` re-sent) |
| **Proof 4** | Dual-bearer failover (Bearer 0 jammed -> Bearer 1 LoRa) | `120 B <= 200 B` MTU `P0` alert authenticated & delivered |
| **Proof 5** | Multi-hop partial-rank RLNC recoding (`40%` hop-2 loss) | Store-Decode-Forward `0%` vs RLNC Recoding `100%` (`52` pkts, `3.33 ms`) |
| **Proof 6** | 12-node mesh: PRoPHETv2 (RFC 6693) + Spray-Focus `L=3` | `24/24 (100%)` delivery with **`-52.3%` fewer RF transmissions** (`126` vs `264`) |
| **Proof 7** | Live UDP FIPS-203 ML-KEM-1024 handshake & re-keying | Epoch 1 -> Epoch 2 rotation (`1.39 ms`), old Epoch 1 frame rejected |
| **Proof 8** | Real Linux PTY/TTY raw KISS LoRa framing | `120 B` wire -> `123 B` KISS (`0xC0`/`0xDB` escaped) -> SIV verified |
| **Proof 9** | Byzantine RLNC pollution attack (`NFEA`/`NREA`) | `25/25` tampered packets quarantined (`rc=-2`), `100%` CRC32C recovery (`5.01 ms`) |
| **Proof 10** | Partner-only encrypted GPS (`DDIL_MSG_GPS_FIX`) | `120 B <= 200 B` LoRa MTU; Partner B decrypted, Relay C + `cluster_key` + replay REJECTED (`0.21 ms`) |

## Quick Build & Verify

```bash
make all && make test && make test-asan && make bench
```
