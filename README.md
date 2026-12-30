# nibblx-ddil

Zero-dependency DDIL (Denied, Disrupted, Intermittent, Limited) mesh and state sync engine written in C++20 and `std`-only Rust.

## Overview

`nibblx-ddil` is built for air-gapped, jammed, and intermittently connected edge networks where TCP handshakes stall and central servers do not exist. It combines Delay-Tolerant Networking (Store-Carry-Forward), `GF(256)` systematic Cauchy + rateless RLNC erasure coding with **in-network partial-rank RLNC recoding** and **Keyed Homomorphic `GF(256)` MAC pollution-attack quarantine**, **PRoPHETv2 (IRTF RFC 6693) + Binary Spray-and-Focus** probabilistic mesh routing, atomic two-phase Hybrid Logical Clock Delta-CRDTs with 16-bucket SHA3-256 Merkle anti-entropy, **live peer-to-peer FIPS-203 ML-KEM-1024 session establishment & epoch re-keying**, NIBBLX-512 SIV wire security, and a **Linux Serial/UART KISS framing LoRa transport adapter** (with explicit POSIX baud-rate configuration) into a single static daemon (`ddild`) with **0 external Rust crates** and **0 third-party C/C++ libraries**.

## Peer-Reviewed Algorithms Implemented (`v1.4.2`)

1. **In-Network RLNC Recoding** (*Ho et al., "A Random Linear Network Coding Approach to Multicast", IEEE Trans. Info. Theory 52(10), 2006*): Intermediate relays holding only a partial RREF basis (`rank < K`) generate fresh `GF(256)` linear combinations (`NREC`/`NREA` packets with explicit `K`-byte coding vectors) without waiting to decode the full bundle.
2. **Homomorphic `GF(256)` MAC Pollution Defense** (*Agrawal & Boneh, ACNS 2009*): Appends an 8-byte homomorphic linear MAC tag (`NFEA`/`NREA`) verified BEFORE Gauss-Jordan RREF insertion, quarantining Byzantine or 1-bit tampered packets (`DDIL_FEC_ERR_POLLUTION = -2`) while preserving tag validity across multi-hop partial-rank recoding.
3. **PRoPHETv2 Probabilistic Routing** (*IRTF RFC 6693, Lindgren et al., Aug 2012*): Encounter delivery predictability ($P_{\text{init}} = 0.75$), exponential time aging ($\gamma = 0.999$), and non-saturating PRoPHETv2 `max()` transitive relay predictability ($\beta = 0.9$).
4. **Binary Spray-and-Focus** (*Spyropoulos, Psounis, Raghavendra, ACM SIGCOMM WDTN 2005 & IEEE PerCom 2007*): Bounds total copies $L$ per bundle via binary split ($\lfloor n/2 \rfloor$) in the Spray phase and single-copy custody transfer (no extra copies created) toward higher-predictability carriers in the Focus phase ($n = 1$).

## Components

| Module | Language | Scope & Verified v1.4.2 Behavior |
|---|---|---|
| `core-fec` | C++20 | `GF(256)` systematic Cauchy MDS + rateless RLNC erasure codec (`K <= 128`), in-network partial-rank RLNC recoding (`NREC`/`NREA`), 8-byte Keyed Homomorphic `GF(256)` MAC pre-RREF pollution defense (`-2`), online Gauss-Jordan RREF decoder, CRC32C payload check, and binary checkpoint export/import. |
| `core-crdt` | C++20 | Hybrid Logical Clock (GPS-denied clock-drift resilient), LWW-Element-Map CRDT with tombstones, 16-bucket SHA3-256 Merkle anti-entropy digest (single-key edit dirties 1/16 buckets), atomic two-phase validate-then-commit binary delta merger. |
| `core-wire` | C++20 | FIPS-203 ML-KEM-1024 (Sec 7.2 `ek` validation + 4x NIST FIPS-202 KATs), domain-separated SHA3-256 session KDF, NIBBLX-512 2-pass SIV AEAD, fixed-size traffic-shape bucket padding (`64..1400 B`), `O(1)` 64-bit sliding replay window, `mlock()` & volatile zeroization. |
| `ddild` | Rust (`std` only) | `handshake.rs` (live peer-to-peer ML-KEM-1024 handshake & epoch re-keying), `serial_kiss.rs` (Linux `/dev/ttyUSB*` raw 8N1 TTY KISS framing with `9600`/`57600`/`115200` baud & 200 B MTU), `routing.rs` (PRoPHETv2 RFC 6693 + Binary Spray-and-Focus), `store.rs` (`P0..P3` atomic `0600` SIV queue with `Drop` key zeroization & directory `fsync`), live Merkle anti-entropy sync, and 10/10 live chaos benchmark suite. |

## Verified v1.4.2 Chaos & Comparative Benchmarks

Captured from `./ddild/target/release/ddild chaos-bench` over live OS UDP sockets and Linux PTY serial devices (16 KB bundle, `K = 32`, `512 B` symbols):

| Packet Loss | Raw UDP Delivery | ARQ Rounds (5 ms RTT) | `nibblx-ddil` (FEC + PQ SIV) |
|---|---|---|---|
| `0%` | `100%` | `1 rtt (~5 ms)` | `100%` (`32 pkts`, `0.97 ms`) |
| `30%` | `0%` | `7 rtt (~35 ms)` | `100%` (`46 pkts`, `1.02 ms`) |
| `50%` | `0%` | `13 rtt (~65 ms)` | `100%` (`75 pkts`, `1.55 ms`) |
| `70%` | `0%` | `27 rtt (~135 ms)` | `100%` (`107 pkts`, `1.94 ms`) |

Additional verified proofs in `chaos-bench` (`10/10 PASS`):
- **Proof 2 — 5-Node 3-Way Partition-Heal + 60% Jamming**: 150 concurrent conflicting ops across 3 isolated islands converge to an identical SHA3-256 CRDT root in `2.76 ms` (`88` FEC packets).
- **Proof 3 — Short-Contact Cutoff + Hard Reboot Resume**: 32 KB bundle (`K = 64`) cut at rank `32/64`, persisted to `0600` SIV checkpoint, reloaded after simulated `SIGKILL`, and completed with exactly `32` repair symbols (`0` re-sent).
- **Proof 4 — Dual-Bearer Jamming Failover**: Bearer 0 (UDP/MANET) jammed at `100%` loss -> `P0` alert fails over to Bearer 1 (LoRa 865 MHz, `120 B <= 200 B` MTU) and arrives authenticated.
- **Proof 5 — Multi-Hop In-Network RLNC Recoding vs Store-Decode-Forward**: Relay A holds only `17/32` rank and Relay B holds only `20/32` rank (Store-Decode-Forward stalls at `0%`). Both recode over `GF(256)` across a `40%` lossy second hop -> Destination achieves **`100%` CRC32C-verified recovery** (`52` recoded packets, `3.33 ms`).
- **Proof 6 — PRoPHETv2 (RFC 6693) + Binary Spray-and-Focus (`L=3`) vs Epidemic Flooding (12-Node Mesh)**: Both achieve `24/24 (100%)` delivery, while `nibblx-ddil` cuts total radio transmissions from `264` down to `126` (**`-52.3%` fewer RF transmissions**).
- **Proof 7 — Live Peer-to-Peer FIPS-203 ML-KEM-1024 Handshake & Epoch Re-Keying**: Two live UDP peers complete Epoch 1 and Epoch 2 ML-KEM-1024 handshakes (`1.39 ms`), derive matching session keys, and verify old Epoch 1 frames are cryptographically rejected after key rotation.
- **Proof 8 — Real Linux TTY/PTY Serial KISS LoRa Transport**: Opens a real Linux kernel PTY pair in raw mode, transmits a `120 B` SIV-authenticated `P0` alert containing deliberate `0xC0` (`FEND`) and `0xDB` (`FESC`) bytes (`123 B` KISS framed), and verifies exact authenticated recovery.
- **Proof 9 — Byzantine RLNC Pollution Attack Quarantine**: Active compromised relay injects `25` 1-bit tampered packets (`5` `NFEA` into Relay A + `20` `NREA` data/coefficient flips into Destination). `25/25` are quarantined (`DDIL_FEC_ERR_POLLUTION = -2`) before touching RREF, and Destination achieves **`100%` CRC32C-verified recovery** (`5.01 ms`).
- **Proof 10 — Partner-Only Encrypted GPS Telemetry (`gps.rs`)**: Checksum-verified NMEA-0183 `$GPGGA` fix sealed as `120 B <= 200 B` LoRa MTU frame exclusively under the partner's pairwise FIPS-203 ML-KEM-1024 session key (`DDIL_MSG_GPS_FIX`). Authorized Partner B decrypts exact coordinates (`34.1520N, 77.5770E, 3512.0m`, `0.21 ms`), while non-partner Relay C (even with `cluster_key` and its own ML-KEM session) and replays are cryptographically rejected.

## Build & Verification

```bash
# Build all three C++20 cores and ddild (release, zero warnings)
make all

# Run unit tests across all C++20 cores, Rust tests, and self-test
make test

# Run ASan/UBSan across all C++20 cores
make test-asan

# Run live multi-node UDP + Linux PTY chaos & comparative benchmarks (10/10 proofs)
make bench

# Regenerate CycloneDX 1.5 SBOM
python3 tools/generate_sbom.py
```

## Running a Live Node (UDP + Optional LoRa Serial KISS)

```bash
DDIL_CLUSTER_SECRET="replace-with-strong-cluster-secret" \
./ddild/target/release/ddild serve 101 0.0.0.0:9301 ./node101_store --lora-serial /dev/ttyUSB0 --lora-baud 115200 --gps-serial auto --gps-baud 9600 --gps-partners 102 127.0.0.1:9302
```

## Repository Files & License

- **SBOM**: [`docs/sbom-cyclonedx.json`](docs/sbom-cyclonedx.json)
- **Security Policy**: [`SECURITY.md`](SECURITY.md)
- **License**: Source-available for non-commercial evaluation and technical audit only — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
