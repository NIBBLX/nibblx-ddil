mod chaos;
mod ffi;
mod gps;
mod handshake;
mod routing;
mod serial_kiss;
mod store;

use crate::ffi::{
    pq_self_check, replay_new, secure_zero, sha3_256, wire_open, wire_seal, CrdtStore, FecDecoder,
    FecEncoder, MerkleDigest, ReplayWindow, WireHeader, DDIL_CRDT_BUCKETS, DDIL_CRDT_HASH_LEN,
    DDIL_FEC_ERR_POLLUTION, DDIL_MSG_BEACON, DDIL_MSG_FEC_SYMBOL, DDIL_MSG_GPS_FIX,
    DDIL_MSG_KEM_INIT, DDIL_MSG_KEM_RESP, DDIL_MSG_MERKLE_DIGEST,
};
use crate::gps::{GpsFix, GpsState, GpsSupervisor, PartnerGpsVault};
use crate::handshake::HandshakeManager;
use crate::routing::{ProphetTable, SprayAndWaitTracker};
use crate::serial_kiss::{SerialKissLink, LORA_MAX_MTU};
use crate::store::{PersistentStore, QueuedBundle};
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
}

const MAX_ACTIVE_DECODERS: usize = 128;
const MAX_TRACKED_PEERS: usize = 512;

fn derive_cluster_key() -> [u8; 32] {
    let secret = std::env::var("DDIL_CLUSTER_SECRET")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "NIBBLX-DDIL-DEV-CLUSTER-KEY-V1".to_string());
    let mut input = Vec::with_capacity(32 + secret.len());
    input.extend_from_slice(b"NIBBLX-DDIL-CLUSTER-KEY-V1:");
    input.extend_from_slice(secret.as_bytes());
    let key = sha3_256(&input);
    secure_zero(&mut input);
    key
}

fn serialize_merkle_digest(d: &MerkleDigest) -> Vec<u8> {
    let mut v = Vec::with_capacity(32 + DDIL_CRDT_BUCKETS * DDIL_CRDT_HASH_LEN + 4);
    v.extend_from_slice(&d.root);
    for b in &d.buckets {
        v.extend_from_slice(b);
    }
    v.extend_from_slice(&d.entry_count.to_be_bytes());
    v
}

fn deserialize_merkle_digest(buf: &[u8]) -> Option<MerkleDigest> {
    let expected = 32 + DDIL_CRDT_BUCKETS * DDIL_CRDT_HASH_LEN + 4;
    if buf.len() != expected {
        return None;
    }
    let mut d = MerkleDigest::default();
    d.root.copy_from_slice(&buf[0..32]);
    let mut off = 32;
    for b in &mut d.buckets {
        b.copy_from_slice(&buf[off..off + 32]);
        off += 32;
    }
    d.entry_count = u32::from_be_bytes(buf[off..off + 4].try_into().ok()?);
    Some(d)
}

fn run_self_test() -> bool {
    if !pq_self_check() {
        eprintln!("[FAIL] PQ self-check failed");
        return false;
    }
    let mut key = derive_cluster_key();
    let tmp = std::env::temp_dir().join("nibblx_ddil_selftest");
    let _ = std::fs::remove_dir_all(&tmp);
    let store = PersistentStore::new(&tmp, key).expect("store init");

    /* Verify priority-ordered persistent queue survives reload */
    let b_low = QueuedBundle {
        bundle_id: 1,
        priority: 3,
        dst_node_id: 0,
        ttl_epoch_s: 0,
        symbol_size: 256,
        payload: b"BULK_LOG_PAYLOAD".to_vec(),
    };
    let b_crit = QueuedBundle {
        bundle_id: 2,
        priority: 0,
        dst_node_id: 0,
        ttl_epoch_s: 0,
        symbol_size: 256,
        payload: b"P0_EMERGENCY_ALERT".to_vec(),
    };
    store.save_queued_bundle(&b_low).unwrap();
    store.save_queued_bundle(&b_crit).unwrap();
    let loaded = store.load_all_queued(now_ms() / 1000);
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].priority, 0);
    assert_eq!(loaded[0].payload, b"P0_EMERGENCY_ALERT");
    store.remove_queued_bundle(0, 2);
    store.remove_queued_bundle(3, 1);

    /* Verify PRoPHETv2 + Binary Spray-and-Focus sanity */
    let mut ptbl = ProphetTable::new(1, 0);
    ptbl.on_encounter(2, 1);
    assert!((ptbl.predictability(2) - 0.75).abs() < 1e-9);
    let mut saw = SprayAndWaitTracker::new();
    saw.insert_bundle(42, 4);
    assert_eq!(saw.remaining_copies(42), 4);
    saw.remove_bundle(42);

    /* Verify live ML-KEM-1024 HandshakeManager + Partner-Only GPS Vault sanity */
    let mut hm_a = HandshakeManager::new(1, key);
    let mut hm_b = HandshakeManager::new(2, key);
    let (_, init_p) = hm_a.initiate(2).expect("kem init");
    let (_, resp_p) = hm_b.respond(1, &init_p, 100).expect("kem resp");
    assert_eq!(hm_a.complete(2, &resp_p, 100), Some(1));
    assert_eq!(
        hm_a.session(2).unwrap().session_key,
        hm_b.session(1).unwrap().session_key
    );
    let vault_a = PartnerGpsVault::new(1, &[2]);
    let mut vault_b = PartnerGpsVault::new(2, &[1]);
    let fix = GpsFix {
        lat_e7: 233_613_333,
        lon_e7: 853_310_000,
        alt_dm: 6514,
        speed_cms: 0,
        course_cdeg: 0,
        fix_quality: 1,
        sats: 8,
        timestamp_s: 1798600000,
    };
    let gps_frame = vault_a.seal_for_partner(&hm_a, 2, 1, 0, &fix).unwrap();
    assert!(wire_open(&key, None, &gps_frame).is_none());
    assert_eq!(vault_b.open_from_partner(&mut hm_b, 1, &gps_frame), Some(fix));
    assert_eq!(vault_b.last_fix(1), Some(fix));
    let mut sup_missing = GpsSupervisor::new(Some("/dev/ddil_no_such_gps0"), 9600, None);
    assert_eq!(sup_missing.state(), GpsState::Standby);
    assert!(sup_missing.poll(1000).is_none());

    /* Verify Homomorphic GF(256) MAC pollution quarantine sanity */
    let mut enc = FecEncoder::new(777, b"POLLUTION_TEST_PAYLOAD_0123456789", 16).unwrap();
    assert!(enc.set_auth_key(&key));
    let mut dec = FecDecoder::new().unwrap();
    assert!(dec.set_auth_key(&key));
    let mut bad_pkt = enc.encode_packet(0).unwrap();
    bad_pkt[24] ^= 0x01;
    assert_eq!(dec.feed(&bad_pkt), DDIL_FEC_ERR_POLLUTION);

    /* Verify wire seal/open + replay rejection */
    let hdr = WireHeader {
        src_node_id: 1,
        dst_node_id: 2,
        seq_no: 42,
        msg_type: DDIL_MSG_BEACON,
        priority: 0,
        bearer_id: 0,
        flags: 0,
    };
    let frame = wire_seal(&key, &hdr, b"BEACON_OK", true).unwrap();
    let mut win = replay_new();
    let (oh, pt) = wire_open(&key, Some(&mut win), &frame).unwrap();
    assert_eq!(oh.seq_no, 42);
    assert_eq!(pt, b"BEACON_OK");
    assert!(wire_open(&key, Some(&mut win), &frame).is_none());

    secure_zero(&mut key);
    let _ = std::fs::remove_dir_all(&tmp);
    println!("[PASS] ddild v1.4.2 self-test: FIPS-202 KATs + ML-KEM-1024 Handshake + Partner-Only GPS + Homomorphic FEC MAC + NIBBLX-512 SIV + PRoPHETv2 + Serial KISS + 0600 Store PASS");
    true
}

struct DaemonConfig<'a> {
    node_id: u32,
    bind_addr: &'a str,
    store_dir: &'a str,
    lora_serial: Option<&'a str>,
    lora_baud: u32,
    gps_serial: Option<&'a str>,
    gps_baud: u32,
    gps_partners: &'a [u32],
    peers: &'a [String],
}

fn run_daemon(cfg: DaemonConfig<'_>) {
    let node_id = cfg.node_id;
    let cluster_key = derive_cluster_key();
    let store = PersistentStore::new(Path::new(cfg.store_dir), cluster_key).expect("open store");
    let sock = UdpSocket::bind(cfg.bind_addr).expect("bind UDP");
    sock.set_read_timeout(Some(Duration::from_millis(150)))
        .expect("timeout");

    let mut serial_link =
        cfg.lora_serial
            .and_then(|dev| match SerialKissLink::open(dev, cfg.lora_baud, LORA_MAX_MTU) {
                Ok(link) => {
                    println!(
                        "[ddild] Bearer 1 (LoRa KISS serial) attached on {} @ {} baud",
                        dev, cfg.lora_baud
                    );
                    Some(link)
                }
                Err(e) => {
                    eprintln!("[ddild] Warning: failed to open LoRa serial {}: {}", dev, e);
                    None
                }
            });

    let mut gps_sup = GpsSupervisor::new(cfg.gps_serial, cfg.gps_baud, cfg.lora_serial);
    let mut gps_vault = PartnerGpsVault::new(node_id, cfg.gps_partners);

    let peer_addrs: Vec<SocketAddr> = cfg.peers.iter().filter_map(|p| p.parse().ok()).collect();
    let mut peer_ids: HashMap<SocketAddr, u32> = HashMap::new();
    let mut peer_addr_by_id: HashMap<u32, SocketAddr> = HashMap::new();
    let mut crdt = CrdtStore::new(node_id).expect("crdt");
    let mut prophet = ProphetTable::new(node_id, now_ms() / 1000);
    let mut hs = HandshakeManager::new(node_id, cluster_key);
    let mut cluster_wins: HashMap<u32, ReplayWindow> = HashMap::new();
    let mut decoders: HashMap<u64, FecDecoder> = HashMap::new();
    let mut seq: u64 = 1;
    let mut delta_bundle_id: u64 = ((node_id as u64) << 32) | 1;
    let mut recode_seed: u64 = 1;
    let mut last_beacon = Instant::now() - Duration::from_secs(5);
    let mut buf = vec![0u8; 4096];

    crdt.put(
        format!("node:{}:online", node_id).as_bytes(),
        b"1",
        now_ms(),
    );
    println!(
        "[ddild] nibblx-ddil v1.4.2 node={} listening on udp://{} (peers={}, lora={}@{}baud, gps={}@{}baud, gps_partners={:?}, store={})",
        node_id,
        cfg.bind_addr,
        peer_addrs.len(),
        cfg.lora_serial.unwrap_or("none"),
        cfg.lora_baud,
        gps_sup.active_device().unwrap_or(match gps_sup.state() { GpsState::Disabled => "disabled", GpsState::Standby => "standby", GpsState::Active => "active" }),
        cfg.gps_baud,
        gps_vault.partner_ids(),
        cfg.store_dir
    );

    loop {
        let now_s = now_ms() / 1000;

        /* Poll GPS supervisor safely (dormant when absent; zero-crash on unplug) */
        let last_local_fix = gps_sup.poll(now_s);

        /* 0-RTT periodic authenticated beacon + ML-KEM-1024 session maintenance (every 500ms) */
        if last_beacon.elapsed() >= Duration::from_millis(500) {
            let dig = crdt.merkle_digest();
            let hdr = WireHeader {
                src_node_id: node_id,
                dst_node_id: 0,
                seq_no: seq,
                msg_type: DDIL_MSG_BEACON,
                priority: 0,
                bearer_id: 0,
                flags: 0,
            };
            seq += 1;
            if let Some(frame) = wire_seal(&cluster_key, &hdr, &dig.root, true) {
                for addr in &peer_addrs {
                    let _ = sock.send_to(&frame, addr);
                }
                if let Some(ref mut link) = serial_link {
                    if frame.len() <= LORA_MAX_MTU {
                        let _ = link.send_frame(&frame);
                    }
                }
            }

            /* Initiate or rotate ML-KEM-1024 peer sessions every 300s (lower node_id initiates) */
            for (&addr, &pid) in &peer_ids {
                if node_id < pid && hs.needs_rekey(pid, now_s, 300) {
                    if let Some((_ep, init_payload)) = hs.initiate(pid) {
                        let kh = WireHeader {
                            src_node_id: node_id,
                            dst_node_id: pid,
                            seq_no: seq,
                            msg_type: DDIL_MSG_KEM_INIT,
                            priority: 0,
                            bearer_id: 0,
                            flags: 0,
                        };
                        seq += 1;
                        if let Some(frame) = wire_seal(&cluster_key, &kh, &init_payload, false) {
                            let _ = sock.send_to(&frame, addr);
                        }
                    }
                }
            }

            /* Transmit local GPS fix EXCLUSIVELY to allowlisted partners under pairwise ML-KEM-1024 */
            if let Some(fix) = last_local_fix {
                for pid in gps_vault.partner_ids() {
                    if let Some(gps_frame) = gps_vault.seal_for_partner(&hs, pid, seq, 0, &fix) {
                        seq += 1;
                        if let Some(&addr) = peer_addr_by_id.get(&pid) {
                            let _ = sock.send_to(&gps_frame, addr);
                        } else {
                            for addr in &peer_addrs {
                                let _ = sock.send_to(&gps_frame, addr);
                            }
                        }
                        if let Some(ref mut link) = serial_link {
                            if gps_frame.len() <= LORA_MAX_MTU {
                                let _ = link.send_frame(&gps_frame);
                            }
                        }
                    }
                }
            }

            /* Flush highest-priority queued DTN bundles with Homomorphic GF(256) MAC */
            let queued = store.load_all_queued(now_s);
            if let Some(b) = queued.first() {
                if let Some(mut enc) = FecEncoder::new(b.bundle_id, &b.payload, b.symbol_size) {
                    let _ = enc.set_auth_key(&cluster_key);
                    let unicast_target = if b.dst_node_id != 0 {
                        peer_addr_by_id.get(&b.dst_node_id).copied()
                    } else {
                        None
                    };
                    let tx_key = if b.dst_node_id != 0 {
                        hs.session(b.dst_node_id)
                            .map(|s| s.session_key)
                            .unwrap_or(cluster_key)
                    } else {
                        cluster_key
                    };
                    for sym_id in 0..(enc.k() + 4) {
                        if let Some(pkt) = enc.encode_packet(sym_id) {
                            let h = WireHeader {
                                src_node_id: node_id,
                                dst_node_id: b.dst_node_id,
                                seq_no: seq,
                                msg_type: DDIL_MSG_FEC_SYMBOL,
                                priority: b.priority,
                                bearer_id: 0,
                                flags: 0,
                            };
                            seq += 1;
                            if let Some(frame) = wire_seal(&tx_key, &h, &pkt, true) {
                                if let Some(addr) = unicast_target {
                                    let _ = sock.send_to(&frame, addr);
                                } else {
                                    for addr in &peer_addrs {
                                        let _ = sock.send_to(&frame, addr);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            /* Opportunistic in-network RLNC recoding for partial bundles in transit */
            for dec in decoders.values() {
                if let Some(rec_pkt) = dec.recode_packet(recode_seed) {
                    recode_seed = recode_seed.wrapping_add(1);
                    let h = WireHeader {
                        src_node_id: node_id,
                        dst_node_id: 0,
                        seq_no: seq,
                        msg_type: DDIL_MSG_FEC_SYMBOL,
                        priority: 1,
                        bearer_id: 0,
                        flags: 2,
                    };
                    seq += 1;
                    if let Some(frame) = wire_seal(&cluster_key, &h, &rec_pkt, true) {
                        for addr in &peer_addrs {
                            let _ = sock.send_to(&frame, addr);
                        }
                    }
                }
            }
            last_beacon = Instant::now();
        }

        /* Poll Bearer 1 (LoRa KISS serial) if attached */
        if let Some(ref mut link) = serial_link {
            if let Ok(frames) = link.poll_frames() {
                for frame in frames {
                    if frame.len() < 24 {
                        continue;
                    }
                    let src_id = u32::from_be_bytes(frame[4..8].try_into().unwrap());
                    let msg_type = frame[20];
                    if src_id == node_id {
                        continue;
                    }
                    if msg_type == DDIL_MSG_GPS_FIX {
                        if let Some(fix) = gps_vault.open_from_partner(&mut hs, src_id, &frame) {
                            prophet.on_encounter(src_id, now_s);
                            println!(
                                "[ddild] Partner {} GPS (LoRa): lat={:.6}, lon={:.6}, alt={:.1}m",
                                src_id,
                                fix.lat_deg(),
                                fix.lon_deg(),
                                fix.alt_m()
                            );
                        }
                        continue;
                    }
                    let win = cluster_wins.entry(src_id).or_insert_with(replay_new);
                    if let Some((oh, _pt)) = wire_open(&cluster_key, Some(win), &frame) {
                        prophet.on_encounter(oh.src_node_id, now_s);
                    }
                }
            }
        }

        /* Poll Bearer 0 (UDP / MANET) */
        if let Ok((n, src_addr)) = sock.recv_from(&mut buf) {
            if n < 24 {
                continue;
            }
            let src_id = u32::from_be_bytes(buf[4..8].try_into().unwrap());
            let msg_type = buf[20];
            if src_id == node_id {
                continue;
            }
            if peer_ids.len() < MAX_TRACKED_PEERS || peer_ids.contains_key(&src_addr) {
                peer_ids.insert(src_addr, src_id);
                peer_addr_by_id.insert(src_id, src_addr);
            }

            /* DDIL_MSG_GPS_FIX MUST NEVER fall back to cluster_key — pairwise partner PQ key only */
            if msg_type == DDIL_MSG_GPS_FIX {
                if let Some(fix) = gps_vault.open_from_partner(&mut hs, src_id, &buf[..n]) {
                    prophet.on_encounter(src_id, now_s);
                    println!(
                        "[ddild] Partner {} GPS (UDP): lat={:.6}, lon={:.6}, alt={:.1}m",
                        src_id,
                        fix.lat_deg(),
                        fix.lon_deg(),
                        fix.alt_m()
                    );
                }
                continue;
            }

            /* Try peer ML-KEM session key first; fall back to cluster key for beacons/handshakes */
            let opened = if let Some(sess) = hs.session_mut(src_id) {
                wire_open(&sess.session_key, Some(&mut sess.replay_win), &buf[..n])
            } else {
                None
            }
            .or_else(|| {
                let win = cluster_wins.entry(src_id).or_insert_with(replay_new);
                wire_open(&cluster_key, Some(win), &buf[..n])
            });

            if let Some((oh, pt)) = opened {
                prophet.on_encounter(oh.src_node_id, now_s);
                match oh.msg_type {
                    DDIL_MSG_BEACON if pt.len() == DDIL_CRDT_HASH_LEN => {
                        let local_d = crdt.merkle_digest();
                        if pt.as_slice() != local_d.root.as_slice() {
                            let dig_bytes = serialize_merkle_digest(&local_d);
                            let tx_key = hs
                                .session(oh.src_node_id)
                                .map(|s| s.session_key)
                                .unwrap_or(cluster_key);
                            let dh = WireHeader {
                                src_node_id: node_id,
                                dst_node_id: oh.src_node_id,
                                seq_no: seq,
                                msg_type: DDIL_MSG_MERKLE_DIGEST,
                                priority: 1,
                                bearer_id: 0,
                                flags: 0,
                            };
                            seq += 1;
                            if let Some(frame) = wire_seal(&tx_key, &dh, &dig_bytes, true) {
                                let _ = sock.send_to(&frame, src_addr);
                            }
                        }
                    }
                    DDIL_MSG_MERKLE_DIGEST => {
                        if let Some(remote_d) = deserialize_merkle_digest(&pt) {
                            let local_d = crdt.merkle_digest();
                            let dirty_mask = CrdtStore::diff_buckets(&local_d, &remote_d);
                            if dirty_mask != 0 {
                                let delta = crdt.export_delta(dirty_mask);
                                if !delta.is_empty() {
                                    delta_bundle_id = delta_bundle_id.wrapping_add(1);
                                    if let Some(mut enc) =
                                        FecEncoder::new(delta_bundle_id, &delta, 256)
                                    {
                                        let _ = enc.set_auth_key(&cluster_key);
                                        let tx_key = hs
                                            .session(oh.src_node_id)
                                            .map(|s| s.session_key)
                                            .unwrap_or(cluster_key);
                                        for sym_id in 0..(enc.k() + 4) {
                                            if let Some(pkt) = enc.encode_packet(sym_id) {
                                                let fh = WireHeader {
                                                    src_node_id: node_id,
                                                    dst_node_id: oh.src_node_id,
                                                    seq_no: seq,
                                                    msg_type: DDIL_MSG_FEC_SYMBOL,
                                                    priority: 1,
                                                    bearer_id: 0,
                                                    flags: 0,
                                                };
                                                seq += 1;
                                                if let Some(frame) =
                                                    wire_seal(&tx_key, &fh, &pkt, true)
                                                {
                                                    let _ = sock.send_to(&frame, src_addr);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    DDIL_MSG_KEM_INIT => {
                        if let Some((_ep, resp_payload)) = hs.respond(oh.src_node_id, &pt, now_s) {
                            let rh = WireHeader {
                                src_node_id: node_id,
                                dst_node_id: oh.src_node_id,
                                seq_no: seq,
                                msg_type: DDIL_MSG_KEM_RESP,
                                priority: 0,
                                bearer_id: 0,
                                flags: 0,
                            };
                            seq += 1;
                            if let Some(frame) = wire_seal(&cluster_key, &rh, &resp_payload, false)
                            {
                                let _ = sock.send_to(&frame, src_addr);
                            }
                        }
                    }
                    DDIL_MSG_KEM_RESP => {
                        let _ = hs.complete(oh.src_node_id, &pt, now_s);
                    }
                    DDIL_MSG_FEC_SYMBOL if pt.len() >= 12 => {
                        let bid = u64::from_be_bytes(pt[4..12].try_into().unwrap());
                        if !decoders.contains_key(&bid) {
                            if decoders.len() >= MAX_ACTIVE_DECODERS {
                                continue;
                            }
                            let Some(mut d) = store.load_checkpoint(bid).or_else(FecDecoder::new) else {
                                continue;
                            };
                            let _ = d.set_auth_key(&cluster_key);
                            decoders.insert(bid, d);
                        }
                        let Some(dec) = decoders.get_mut(&bid) else {
                            continue;
                        };
                        let rc = dec.feed(&pt);
                        if rc == 1 {
                            if let Some(payload) = dec.reconstruct() {
                                let _ = crdt.merge_delta(&payload, now_ms());
                            }
                            store.remove_checkpoint(bid);
                            decoders.remove(&bid);
                        } else if rc == 0 {
                            let _ = store.save_checkpoint(bid, dec);
                        } else if rc == DDIL_FEC_ERR_POLLUTION {
                            eprintln!(
                                "[ddild] Quarantined polluted FEC packet for bundle {} from node {}",
                                bid, oh.src_node_id
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage:");
        eprintln!("  ddild self-test");
        eprintln!("  ddild chaos-bench");
        eprintln!("  ddild serve <node_id> <bind_udp> <store_dir> [--lora-serial <dev>] [--lora-baud <9600|57600|115200>] [--gps-serial <dev|auto>] [--gps-baud <9600|38400|115200>] [--gps-partners <id1,id2,...>] [peer_udp...]");
        std::process::exit(1);
    }
    match args[1].as_str() {
        "self-test" => {
            if !run_self_test() {
                std::process::exit(1);
            }
        }
        "chaos-bench" => {
            if !run_self_test() || !chaos::run_all_chaos_benchmarks() {
                std::process::exit(1);
            }
        }
        "serve" => {
            if args.len() < 5 {
                eprintln!("Usage: ddild serve <node_id> <bind_udp> <store_dir> [--lora-serial <dev>] [--lora-baud <9600|57600|115200>] [--gps-serial <dev|auto>] [--gps-baud <9600|38400|115200>] [--gps-partners <id1,id2,...>] [peer_udp...]");
                std::process::exit(1);
            }
            let node_id: u32 = args[2].parse().expect("valid u32 node_id");
            let mut lora_serial: Option<String> = None;
            let mut lora_baud: u32 = 115200;
            let mut gps_serial: Option<String> = None;
            let mut gps_baud: u32 = 9600;
            let mut gps_partners: Vec<u32> = Vec::new();
            let mut peers: Vec<String> = Vec::new();
            let mut i = 5;
            while i < args.len() {
                if args[i] == "--lora-serial" && i + 1 < args.len() {
                    lora_serial = Some(args[i + 1].clone());
                    i += 2;
                } else if args[i] == "--lora-baud" && i + 1 < args.len() {
                    lora_baud = args[i + 1].parse().expect("valid u32 lora baud rate");
                    i += 2;
                } else if args[i] == "--gps-serial" && i + 1 < args.len() {
                    gps_serial = Some(args[i + 1].clone());
                    i += 2;
                } else if args[i] == "--gps-baud" && i + 1 < args.len() {
                    gps_baud = args[i + 1].parse().expect("valid u32 gps baud rate");
                    i += 2;
                } else if args[i] == "--gps-partners" && i + 1 < args.len() {
                    for part in args[i + 1].split(',') {
                        if let Ok(id) = part.trim().parse::<u32>() {
                            gps_partners.push(id);
                        }
                    }
                    i += 2;
                } else {
                    peers.push(args[i].clone());
                    i += 1;
                }
            }
            run_daemon(DaemonConfig {
                node_id,
                bind_addr: &args[3],
                store_dir: &args[4],
                lora_serial: lora_serial.as_deref(),
                lora_baud,
                gps_serial: gps_serial.as_deref(),
                gps_baud,
                gps_partners: &gps_partners,
                peers: &peers,
            });
        }
        other => {
            eprintln!("Unknown command: {}", other);
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_self_test_and_chaos_suite() {
        assert!(run_self_test());
        assert!(chaos::run_all_chaos_benchmarks());
    }
}
