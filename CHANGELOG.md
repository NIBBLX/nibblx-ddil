# Changelog

All notable changes to `nibblx-ddil` are documented in this file.

## [1.4.2] - 2026-12-30

### Security & Forensic Bug Fixes
- **SHA3-256 Cluster Key Derivation (`ddild/src/main.rs`, `ddild/src/ffi.rs`)**: Replaced byte-mixing loop with domain-separated FIPS-202 SHA3-256 (`tc_sha3_256`) and safely guarded empty `DDIL_CLUSTER_SECRET`.
- **Authenticated Checkpoint Tag Persistence (`core-fec/src/ddil_fec.cpp`)**: Serialized and restored Homomorphic `GF(256)` MAC `tag_rows` inside `NCKP` checkpoints so post-reboot `NREA` recoding remains cryptographically valid.
- **Wire Replay-Window Ordering & Zero-Padding Check (`core-wire/src/ddil_wire.cpp`)**: Enforced canonical zero-padding verification and caller buffer capacity validation before mutating the 64-bit replay window.
- **Stale Handshake DoS Fix (`ddild/src/handshake.rs`)**: Verified incoming `KEM_RESP` epoch before removing `PendingHandshake` so stale/reordered responses cannot abort an active ML-KEM-1024 handshake.
- **Daemon Memory Bounds (`ddild/src/main.rs`)**: Added `MAX_ACTIVE_DECODERS = 128` and `MAX_TRACKED_PEERS = 512` caps and eliminated `.unwrap()` on `FecDecoder::new()` in the packet loop.

## [1.4.1] - 2026-12-30

### Added
- **Zero-Crash Hot-Plug `GpsSupervisor` (`ddild/src/gps.rs`)**: GPS stays completely dormant (`Disabled`) when unconfigured and enters non-fatal `Standby` when hardware is absent. Supports `--gps-serial auto` (excluding any port bound to `--lora-serial`), auto-activates only when real GPS hardware is present and emitting checksum-verified NMEA-0183, expires stale fixes (`>30s`), and cleanly detaches on mid-run USB/UART unplug without crashing `ddild`.

## [1.4.0] - 2026-12-30

### Added
- **Partner-Only Encrypted GPS Module (`ddild/src/gps.rs`, `DDIL_MSG_GPS_FIX = 8`)**: Zero-dependency NMEA-0183 (`$GPGGA`/`$GNGGA` + `$GPRMC`/`$GNRMC`) parser with strict `*XX` XOR checksum validation, compact 32-byte binary `GpsFix` payload (`120 B <= 200 B` LoRa MTU padded), optional Linux serial GPS reader (`--gps-serial`, `--gps-baud`), and `PartnerGpsVault` (`--gps-partners`) enforcing pairwise FIPS-203 ML-KEM-1024 + NIBBLX-512 SIV isolation (never falls back to `cluster_key`, zeroizes on `Drop`).
- **Proof 10 (`ddild/src/chaos.rs`)**: Live UDP + LoRa MTU partner-only GPS proof verifying authorized partner decryption while rejecting non-partner relays holding `cluster_key` and replays (`0.21 ms`).

## [1.3.0] - 2026-12-30

### Security & Hardening
- **Byzantine RLNC Pollution-Attack Quarantine (`core-fec`)**: Added 8-byte Keyed Homomorphic `GF(256)` MAC (`NFEA`/`NREA`, Agrawal & Boneh ACNS 2009) verified before Gauss-Jordan RREF insertion (`DDIL_FEC_ERR_POLLUTION = -2`) and preserved homomorphically across partial-rank multi-hop recoding.
- **Atomic Two-Phase CRDT Delta Merge (`core-crdt`)**: `ddil_crdt_merge_delta()` now parses and validates the complete delta buffer before mutating store entries or the HLC clock, preventing partial state corruption on truncated buffers.
- **Memory Hygiene & Crash Durability (`ddild/src/store.rs`)**: Added `Drop` zeroization for `seal_key`, zeroization of decrypted temporary buffers, and parent-directory `fsync` after atomic `fs::rename`.

### Added
- **POSIX UART Baud-Rate Configuration (`ddild/src/serial_kiss.rs`)**: Added explicit `cfsetispeed`/`cfsetospeed` (`9600`, `57600`, `115200`) and `CS8 | CREAD | CLOCAL` support via `--lora-baud`.
- **Live Daemon Wiring (`ddild/src/main.rs`)**: Connected live `DDIL_MSG_MERKLE_DIGEST` anti-entropy delta sync, Homomorphic `GF(256)` MAC on live FEC transmissions, and unicast ML-KEM-1024 session-key routing.
- **Proof 9 (`ddild/src/chaos.rs`)**: Added live UDP Byzantine RLNC pollution-attack quarantine proof (`25/25` tampered packets rejected with `-2`, `100%` CRC32C recovery).
- **GitHub CI & Release Metadata**: Added 5-gate GitHub Actions CI workflow (`.github/workflows/ci.yml`), `.gitignore`, `CHANGELOG.md`, and `RELEASE_NOTES.md`.

## [1.2.0] - 2026-12-30
- Added live peer-to-peer FIPS-203 ML-KEM-1024 handshake & epoch re-keying (`ddild/src/handshake.rs`, Proof 7).
- Added real Linux Serial/UART KISS LoRa transport adapter (`ddild/src/serial_kiss.rs`, Proof 8).

## [1.1.0] - 2026-12-30
- Added In-Network Partial-Rank RLNC Recoding (Ho et al., IEEE TIT 2006, Proof 5).
- Added PRoPHETv2 (IRTF RFC 6693 `max()` transitivity) + Binary Spray-and-Focus (`ddild/src/routing.rs`, Proof 6).

## [1.0.0] - 2026-12-30
- Initial zero-dependency C++20 (`core-fec`, `core-crdt`, `core-wire`) + `std`-only Rust (`ddild`) release with Proofs 1–4.
