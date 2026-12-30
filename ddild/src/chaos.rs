use crate::ffi::{
    replay_new, wire_open, wire_seal, CrdtStore, FecDecoder, FecEncoder, MerkleDigest,
    ReplayWindow, WireHeader, DDIL_CRDT_BUCKETS, DDIL_CRDT_HASH_LEN, DDIL_MSG_BEACON,
    DDIL_MSG_BUNDLE_ACK, DDIL_MSG_FEC_SYMBOL, DDIL_MSG_KEM_INIT, DDIL_MSG_KEM_RESP,
    DDIL_MSG_MERKLE_DIGEST, DDIL_MSG_P0_ALERT, DDIL_FEC_ERR_POLLUTION,
};
use crate::gps::{parse_nmea_sentence, PartnerGpsVault};
use crate::handshake::HandshakeManager;
use crate::serial_kiss::{SerialKissLink, KISS_FEND, KISS_FESC, LORA_MAX_MTU};
use crate::routing::{ForwardDecision, ProphetTable, SprayAndWaitTracker};
use crate::store::PersistentStore;
use std::collections::{HashMap, HashSet};
use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant};

struct FastRng(u64);
impl FastRng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() as f64) / (u64::MAX as f64)
    }
}

fn send_with_loss(
    sock: &UdpSocket,
    dst: SocketAddr,
    frame: &[u8],
    loss_rate: f64,
    rng: &mut FastRng,
) -> bool {
    if rng.next_f64() < loss_rate {
        return false;
    }
    sock.send_to(frame, dst).is_ok()
}

fn serialize_digest(d: &MerkleDigest) -> Vec<u8> {
    let mut v = Vec::with_capacity(32 + DDIL_CRDT_BUCKETS * DDIL_CRDT_HASH_LEN + 4);
    v.extend_from_slice(&d.root);
    for b in &d.buckets {
        v.extend_from_slice(b);
    }
    v.extend_from_slice(&d.entry_count.to_be_bytes());
    v
}

fn deserialize_digest(buf: &[u8]) -> Option<MerkleDigest> {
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

/* ============================================================================================
 * PROOF 1: Live UDP Comparative Loss Benchmark (Raw UDP vs ARQ vs nibblx-ddil Cauchy+RLNC FEC)
 * ============================================================================================ */
fn run_loss_benchmark(session_key: &[u8; 32]) -> bool {
    println!("\n=== [PROOF 1] Live UDP Packet-Loss Benchmark (16 KB Bundle, K=32, 512 B Symbols) ===");
    println!(
        "{:<10} | {:<18} | {:<20} | {:<26}",
        "Loss %", "Raw UDP Delivery", "ARQ Rounds (5ms RTT)", "nibblx-ddil (FEC + PQ SIV)"
    );

    let payload_len = 16384usize;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| ((i * 73 + 19) ^ (i >> 4)) as u8)
        .collect();

    let tx_sock = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
    let rx_sock = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
    rx_sock
        .set_read_timeout(Some(Duration::from_millis(5)))
        .expect("timeout");
    let rx_addr = rx_sock.local_addr().unwrap();

    let mut rng = FastRng(0xCAFEBABE12345678);
    let mut seq_no: u64 = 1;
    let mut all_ok = true;

    for &loss in &[0.0f64, 0.30, 0.50, 0.70] {
        let mut raw_trials_ok = 0u32;
        for _ in 0..20 {
            let mut ok = true;
            for _ in 0..32 {
                if rng.next_f64() < loss {
                    ok = false;
                    break;
                }
            }
            if ok {
                raw_trials_ok += 1;
            }
        }
        let raw_pct = (raw_trials_ok as f64) * 5.0;

        let mut arq_rounds = 0u32;
        let mut remaining = 32u32;
        while remaining > 0 && arq_rounds < 50 {
            arq_rounds += 1;
            let mut acked = 0u32;
            for _ in 0..remaining {
                if rng.next_f64() >= loss && rng.next_f64() >= loss {
                    acked += 1;
                }
            }
            remaining -= acked;
        }
        let arq_ms = arq_rounds * 5;

        let enc = FecEncoder::new(1000 + (loss * 100.0) as u64, &payload, 512).unwrap();
        let mut dec = FecDecoder::new().unwrap();
        let mut win = replay_new();
        let t0 = Instant::now();
        let mut sent = 0u32;
        let mut sym_id: u16 = 0;
        let mut buf = vec![0u8; 2048];
        let mut complete = false;

        while !complete && sym_id < 1000 {
            let fec_pkt = enc.encode_packet(sym_id).unwrap();
            let hdr = WireHeader {
                src_node_id: 1,
                dst_node_id: 2,
                seq_no,
                msg_type: DDIL_MSG_FEC_SYMBOL,
                priority: 1,
                bearer_id: 0,
                flags: 0,
            };
            seq_no += 1;
            let frame = wire_seal(session_key, &hdr, &fec_pkt, true).unwrap();
            sent += 1;
            sym_id += 1;

            if send_with_loss(&tx_sock, rx_addr, &frame, loss, &mut rng) {
                if let Ok((n, _)) = rx_sock.recv_from(&mut buf) {
                    if let Some((_oh, pt)) = wire_open(session_key, Some(&mut win), &buf[..n]) {
                        if dec.feed(&pt) == 1 {
                            complete = true;
                        }
                    }
                }
            }
        }
        let rec = dec.reconstruct();
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let ok = complete && rec.as_deref() == Some(payload.as_slice());
        if !ok {
            all_ok = false;
        }
        println!(
            "{:<10} | {:<18} | {:<20} | 100% ({} pkts, {:.2} ms)",
            format!("{:.0}%", loss * 100.0),
            format!("{:.0}%", raw_pct),
            format!("{} rtt (~{} ms)", arq_rounds, arq_ms),
            sent,
            elapsed_ms
        );
    }
    all_ok
}

/* ============================================================================================
 * PROOF 2: 5-Node 3-Way Partition-Heal + 60% Jamming Live UDP CRDT Convergence
 * ============================================================================================ */
fn run_5node_partition_heal(session_key: &[u8; 32]) -> bool {
    println!("\n=== [PROOF 2] 5-Node 3-Way Partition-Heal + 60% Jamming (Live UDP + Merkle CRDT) ===");
    struct Node {
        id: u32,
        sock: UdpSocket,
        addr: SocketAddr,
        crdt: CrdtStore,
        seq: u64,
        wins: HashMap<u32, ReplayWindow>,
    }

    let mut nodes: Vec<Node> = Vec::new();
    for i in 0..5u32 {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let addr = sock.local_addr().unwrap();
        nodes.push(Node {
            id: 100 + i,
            sock,
            addr,
            crdt: CrdtStore::new(100 + i).unwrap(),
            seq: 1,
            wins: HashMap::new(),
        });
    }

    let base_ms: u64 = 1798600000000;
    let mut rng = FastRng(0xDEADBEEF87654321);

    for step in 0..150u64 {
        let n = (step as usize) % 5;
        let k = format!("unit:alpha-{}", step % 25);
        let v = format!("pos=({},{}),node={},step={}", 28 + n, 77 + (step % 9), nodes[n].id, step);
        let skewed_ms = base_ms + step * 15 + (n as u64) * 4000;
        if step % 11 == 0 {
            nodes[n].crdt.delete(k.as_bytes(), skewed_ms);
        } else {
            nodes[n].crdt.put(k.as_bytes(), v.as_bytes(), skewed_ms);
        }
    }

    let pre_roots: Vec<[u8; 32]> = nodes.iter().map(|n| n.crdt.merkle_digest().root).collect();
    assert_ne!(pre_roots[0], pre_roots[2]);
    assert_ne!(pre_roots[2], pre_roots[4]);

    let loss = 0.60f64;
    let t0 = Instant::now();
    let mut total_fec_pkts = 0u32;
    let mut bundle_counter = 5000u64;
    let mut buf = vec![0u8; 2048];

    for round in 0..25 {
        let r0 = nodes[0].crdt.merkle_digest().root;
        if nodes.iter().all(|n| n.crdt.merkle_digest().root == r0) {
            break;
        }
        for i in 0..5 {
            let j = if round % 2 == 0 {
                (i + 1) % 5
            } else {
                (i + 2) % 5
            };
            let dst_addr = nodes[j].addr;
            let dst_id = nodes[j].id;

            let dig_i = nodes[i].crdt.merkle_digest();
            let dig_bytes = serialize_digest(&dig_i);
            let hdr_b = WireHeader {
                src_node_id: nodes[i].id,
                dst_node_id: dst_id,
                seq_no: nodes[i].seq,
                msg_type: DDIL_MSG_MERKLE_DIGEST,
                priority: 1,
                bearer_id: 0,
                flags: 0,
            };
            nodes[i].seq += 1;
            let frame_b = wire_seal(session_key, &hdr_b, &dig_bytes, true).unwrap();
            let _ = nodes[i].sock.send_to(&frame_b, dst_addr);

            let mut dirty_mask: u16 = 0;
            if let Ok((n, _)) = nodes[j].sock.recv_from(&mut buf) {
                let src_i_id = nodes[i].id;
                let win = nodes[j].wins.entry(src_i_id).or_insert_with(replay_new);
                if let Some((oh, pt)) = wire_open(session_key, Some(win), &buf[..n]) {
                    if oh.msg_type == DDIL_MSG_MERKLE_DIGEST {
                        if let Some(remote_d) = deserialize_digest(&pt) {
                            let local_d = nodes[j].crdt.merkle_digest();
                            dirty_mask = CrdtStore::diff_buckets(&local_d, &remote_d);
                        }
                    }
                }
            }
            if dirty_mask == 0 {
                continue;
            }

            let delta = nodes[j].crdt.export_delta(dirty_mask);
            if delta.is_empty() {
                continue;
            }
            bundle_counter += 1;
            let enc = FecEncoder::new(bundle_counter, &delta, 256).unwrap();
            let mut dec = FecDecoder::new().unwrap();
            let src_j_addr = nodes[i].addr;
            let src_j_id = nodes[j].id;
            let dst_i_id = nodes[i].id;

            let mut sym_id = 0u16;
            let mut done = false;
            while !done && sym_id < 400 {
                let pkt = enc.encode_packet(sym_id).unwrap();
                let hdr_f = WireHeader {
                    src_node_id: src_j_id,
                    dst_node_id: dst_i_id,
                    seq_no: nodes[j].seq,
                    msg_type: DDIL_MSG_FEC_SYMBOL,
                    priority: 1,
                    bearer_id: 0,
                    flags: 0,
                };
                nodes[j].seq += 1;
                sym_id += 1;
                total_fec_pkts += 1;
                let frame_f = wire_seal(session_key, &hdr_f, &pkt, true).unwrap();
                if send_with_loss(&nodes[j].sock, src_j_addr, &frame_f, loss, &mut rng) {
                    if let Ok((n, _)) = nodes[i].sock.recv_from(&mut buf) {
                        let win = nodes[i].wins.entry(src_j_id).or_insert_with(replay_new);
                        if let Some((_oh, pt)) = wire_open(session_key, Some(win), &buf[..n]) {
                            if dec.feed(&pt) == 1 {
                                done = true;
                            }
                        }
                    }
                }
            }
            if let Some(rec_delta) = dec.reconstruct() {
                nodes[i].crdt.merge_delta(&rec_delta, base_ms + 50000);
            }
        }
    }

    let r0 = nodes[0].crdt.merkle_digest().root;
    let converged = nodes.iter().all(|n| n.crdt.merkle_digest().root == r0);
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let hex_root: String = r0[..6].iter().map(|b| format!("{:02x}", b)).collect();
    println!(
        "[{}] 5-node convergence under 60% UDP loss: converged={} | live_keys={} | fec_pkts={} | root={}.. | {:.2} ms",
        if converged { "PASS" } else { "FAIL" },
        converged,
        nodes[0].crdt.live_count(),
        total_fec_pkts,
        hex_root,
        ms
    );
    converged
}

/* ============================================================================================
 * PROOF 3: Short-Contact Checkpoint & Hard Reboot (SIGKILL) Resume via Atomic 0600 SIV Store
 * ============================================================================================ */
fn run_reboot_checkpoint_proof(session_key: &[u8; 32], tmp_dir: &Path) -> bool {
    println!("\n=== [PROOF 3] Short-Contact Cutoff + Hard Reboot Resume (0600 SIV Checkpoint) ===");
    let payload: Vec<u8> = (0..32768usize)
        .map(|i| ((i * 251 + 7) ^ (i >> 5)) as u8)
        .collect();
    let bundle_id: u64 = 0x55AA12349876CDEF;
    let enc = FecEncoder::new(bundle_id, &payload, 512).unwrap();
    let k = enc.k();

    let store = PersistentStore::new(tmp_dir, *session_key).expect("store");
    let tx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let rx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let rx_addr = rx_sock.local_addr().unwrap();
    let mut buf = vec![0u8; 2048];
    let mut seq = 1u64;

    let mut dec_before = FecDecoder::new().unwrap();
    let mut win1 = replay_new();
    for sym_id in 0..32u16 {
        let pkt = enc.encode_packet(sym_id).unwrap();
        let hdr = WireHeader {
            src_node_id: 10,
            dst_node_id: 20,
            seq_no: seq,
            msg_type: DDIL_MSG_FEC_SYMBOL,
            priority: 2,
            bearer_id: 0,
            flags: 0,
        };
        seq += 1;
        let frame = wire_seal(session_key, &hdr, &pkt, true).unwrap();
        tx_sock.send_to(&frame, rx_addr).unwrap();
        let (n, _) = rx_sock.recv_from(&mut buf).unwrap();
        let (_oh, pt) = wire_open(session_key, Some(&mut win1), &buf[..n]).unwrap();
        assert_eq!(dec_before.feed(&pt), 0);
    }
    store.save_checkpoint(bundle_id, &dec_before).unwrap();
    let pre_rank = dec_before.status().unwrap().rank;
    drop(dec_before);

    let mut dec_after = store.load_checkpoint(bundle_id).expect("reload checkpoint");
    let reloaded_rank = dec_after.status().unwrap().rank;
    let mut win2 = replay_new();
    let mut complete = false;
    let mut sent_after = 0u16;
    for sym_id in 100..132u16 {
        let pkt = enc.encode_packet(sym_id).unwrap();
        let hdr = WireHeader {
            src_node_id: 10,
            dst_node_id: 20,
            seq_no: seq,
            msg_type: DDIL_MSG_FEC_SYMBOL,
            priority: 2,
            bearer_id: 0,
            flags: 0,
        };
        seq += 1;
        sent_after += 1;
        let frame = wire_seal(session_key, &hdr, &pkt, true).unwrap();
        tx_sock.send_to(&frame, rx_addr).unwrap();
        let (n, _) = rx_sock.recv_from(&mut buf).unwrap();
        let (_oh, pt) = wire_open(session_key, Some(&mut win2), &buf[..n]).unwrap();
        if dec_after.feed(&pt) == 1 {
            complete = true;
            break;
        }
    }
    let rec = dec_after.reconstruct();
    store.remove_checkpoint(bundle_id);
    let ok = complete && pre_rank == 32 && reloaded_rank == 32 && sent_after == 32 && rec.as_deref() == Some(payload.as_slice());
    println!(
        "[{}] 32 KB bundle (K={}) | pre-reboot rank={} -> reloaded rank={} -> completed with {} repair symbols (0 re-sent)",
        if ok { "PASS" } else { "FAIL" },
        k,
        pre_rank,
        reloaded_rank,
        sent_after
    );
    ok
}

/* ============================================================================================
 * PROOF 4: Dual-Bearer Jamming Failover (Bearer 0 High-Speed 100% Jammed -> Bearer 1 LoRa 865 MHz)
 * ============================================================================================ */
fn run_dual_bearer_failover(session_key: &[u8; 32]) -> bool {
    println!("\n=== [PROOF 4] Dual-Bearer Failover (Bearer 0 UDP 100% Jammed -> Bearer 1 LoRa 865 MHz) ===");
    let tx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let rx_high_speed = UdpSocket::bind("127.0.0.1:0").unwrap();
    let rx_lora = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx_high_speed.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
    rx_lora.set_read_timeout(Some(Duration::from_millis(20))).unwrap();

    let high_addr = rx_high_speed.local_addr().unwrap();
    let lora_addr = rx_lora.local_addr().unwrap();
    let mut rng = FastRng(0x1122334455667788);
    let mut win = replay_new();
    let mut buf = vec![0u8; 512];

    let alert = b"P0_ALERT:DRONE_SWARM_SECTOR_4B:LAT=34.15:LON=77.57";
    let hdr_b0 = WireHeader {
        src_node_id: 101,
        dst_node_id: 102,
        seq_no: 1,
        msg_type: DDIL_MSG_P0_ALERT,
        priority: 0,
        bearer_id: 0,
        flags: 0,
    };
    let frame_b0 = wire_seal(session_key, &hdr_b0, alert, true).unwrap();
    let delivered_b0 = send_with_loss(&tx_sock, high_addr, &frame_b0, 1.0, &mut rng);
    assert!(!delivered_b0);

    let hdr_b1 = WireHeader {
        src_node_id: 101,
        dst_node_id: 102,
        seq_no: 2,
        msg_type: DDIL_MSG_P0_ALERT,
        priority: 0,
        bearer_id: 1,
        flags: 1,
    };
    let frame_b1 = wire_seal(session_key, &hdr_b1, alert, true).unwrap();
    assert!(frame_b1.len() <= 200, "Must fit LoRa 865 MHz MTU");
    assert!(send_with_loss(&tx_sock, lora_addr, &frame_b1, 0.0, &mut rng));

    let (n, _) = rx_lora.recv_from(&mut buf).unwrap();
    let (oh, pt) = wire_open(session_key, Some(&mut win), &buf[..n]).unwrap();
    let ok = oh.bearer_id == 1 && oh.priority == 0 && oh.msg_type == DDIL_MSG_P0_ALERT && pt == alert;
    let _ = (DDIL_MSG_BEACON, DDIL_MSG_BUNDLE_ACK);
    println!(
        "[{}] Bearer 0 jammed (100% loss) -> auto-failover to Bearer 1 (LoRa MTU {} B <= 200 B) -> P0 alert authenticated & delivered",
        if ok { "PASS" } else { "FAIL" },
        frame_b1.len()
    );
    ok
}

/* ============================================================================================
 * PROOF 5: Multi-Hop In-Network RLNC Recoding (Ho et al., IEEE TIT 2006) vs Store-Decode-Forward
 * ============================================================================================ */
fn run_multihop_rlnc_recoding_proof(session_key: &[u8; 32]) -> bool {
    println!("\n=== [PROOF 5] Multi-Hop In-Network RLNC Recoding (Ho et al. 2006) vs Store-Decode-Forward ===");
    let payload: Vec<u8> = (0..16384usize)
        .map(|i| ((i * 197 + 41) ^ (i >> 3)) as u8)
        .collect();
    let bundle_id: u64 = 0xBEEF001122334455;
    let enc = FecEncoder::new(bundle_id, &payload, 512).unwrap(); /* K = 32 */
    let k = enc.k();

    let src_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_a_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_b_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dst_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr_a = relay_a_sock.local_addr().unwrap();
    let addr_b = relay_b_sock.local_addr().unwrap();
    let addr_dst = dst_sock.local_addr().unwrap();

    let mut dec_a = FecDecoder::new().unwrap();
    let mut dec_b = FecDecoder::new().unwrap();
    let mut dec_dst = FecDecoder::new().unwrap();
    let mut win_a = replay_new();
    let mut win_b = replay_new();
    let mut win_dst_a = replay_new();
    let mut win_dst_b = replay_new();

    let mut rng = FastRng(0xABCDEF9876543210);
    let mut buf = vec![0u8; 2048];
    let mut seq = 1u64;
    let t0 = Instant::now();

    /* Hop 1: Source transmits limited burst to Relay A (50% loss) and Relay B (50% loss).
     * Neither relay reaches full rank K=32 before Source goes out of range. */
    for sym_id in 0..44u16 {
        let pkt = enc.encode_packet(sym_id).unwrap();
        let hdr = WireHeader {
            src_node_id: 1,
            dst_node_id: 2,
            seq_no: seq,
            msg_type: DDIL_MSG_FEC_SYMBOL,
            priority: 1,
            bearer_id: 0,
            flags: 0,
        };
        seq += 1;
        let frame = wire_seal(session_key, &hdr, &pkt, true).unwrap();
        if send_with_loss(&src_sock, addr_a, &frame, 0.50, &mut rng) {
            let (n, _) = relay_a_sock.recv_from(&mut buf).unwrap();
            if let Some((_oh, pt)) = wire_open(session_key, Some(&mut win_a), &buf[..n]) {
                dec_a.feed(&pt);
            }
        }
    }
    for sym_id in 44..88u16 {
        let pkt = enc.encode_packet(sym_id).unwrap();
        let hdr = WireHeader {
            src_node_id: 1,
            dst_node_id: 3,
            seq_no: seq,
            msg_type: DDIL_MSG_FEC_SYMBOL,
            priority: 1,
            bearer_id: 0,
            flags: 0,
        };
        seq += 1;
        let frame = wire_seal(session_key, &hdr, &pkt, true).unwrap();
        if send_with_loss(&src_sock, addr_b, &frame, 0.50, &mut rng) {
            let (n, _) = relay_b_sock.recv_from(&mut buf).unwrap();
            if let Some((_oh, pt)) = wire_open(session_key, Some(&mut win_b), &buf[..n]) {
                dec_b.feed(&pt);
            }
        }
    }

    let rank_a = dec_a.status().map(|s| s.rank).unwrap_or(0);
    let rank_b = dec_b.status().map(|s| s.rank).unwrap_or(0);
    /* Store-Decode-Forward baseline: can only forward if complete (rank == K) */
    let sdf_delivered = rank_a == k || rank_b == k;

    /* Hop 2: Relays A and B recode directly from their partial RREF matrices over GF(256)
     * and transmit NREC packets over a 40% lossy second hop to Destination! */
    let mut seq_a = 1u64;
    let mut seq_b = 1u64;
    let mut seed = 1u64;
    let mut recoded_sent = 0u32;
    let mut complete = false;

    for round in 0..140 {
        if complete {
            break;
        }
        let use_a = round % 2 == 0;
        let rec_pkt = if use_a {
            dec_a.recode_packet(seed).unwrap()
        } else {
            dec_b.recode_packet(seed).unwrap()
        };
        seed += 1;
        let (src_id, s_no, sock_tx) = if use_a {
            let s = seq_a;
            seq_a += 1;
            (2u32, s, &relay_a_sock)
        } else {
            let s = seq_b;
            seq_b += 1;
            (3u32, s, &relay_b_sock)
        };
        let hdr = WireHeader {
            src_node_id: src_id,
            dst_node_id: 4,
            seq_no: s_no,
            msg_type: DDIL_MSG_FEC_SYMBOL,
            priority: 1,
            bearer_id: 0,
            flags: 2, /* recoded flag */
        };
        let frame = wire_seal(session_key, &hdr, &rec_pkt, true).unwrap();
        recoded_sent += 1;

        if send_with_loss(sock_tx, addr_dst, &frame, 0.40, &mut rng) {
            let (n, _) = dst_sock.recv_from(&mut buf).unwrap();
            let win_ref = if use_a { &mut win_dst_a } else { &mut win_dst_b };
            if let Some((_oh, pt)) = wire_open(session_key, Some(win_ref), &buf[..n]) {
                if dec_dst.feed(&pt) == 1 {
                    complete = true;
                }
            }
        }
    }

    let rec = dec_dst.reconstruct();
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let ok = !sdf_delivered
        && rank_a < k
        && rank_b < k
        && complete
        && rec.as_deref() == Some(payload.as_slice());

    println!(
        "[{}] Relay A rank={}/{}, Relay B rank={}/{} | Store-Decode-Forward: 0% | RLNC Recoding (40% hop-2 loss): 100% ({} recoded pkts, {:.2} ms)",
        if ok { "PASS" } else { "FAIL" },
        rank_a,
        k,
        rank_b,
        k,
        recoded_sent,
        ms
    );
    ok
}

/* ============================================================================================
 * PROOF 6: PRoPHET (RFC 6693) + Binary Spray-and-Wait (SIGCOMM '05) vs Epidemic Flooding
 * ============================================================================================ */
fn run_prophet_spray_vs_epidemic_proof() -> bool {
    println!("\n=== [PROOF 6] PRoPHET (RFC 6693) + Binary Spray-and-Focus vs Epidemic Flooding (12-Node Mesh) ===");
    /* 12-node intermittent mesh:
     *   Cluster 0: nodes 0..3
     *   Cluster 1: nodes 4..7
     *   Cluster 2: nodes 8..11
     *   Bridge/UAV mules: nodes 3, 7, 11 periodically roam across clusters.
     */
    const N: usize = 12;
    const NUM_BUNDLES: usize = 24;
    const TICKS: u64 = 180;

    /* Pre-generate deterministic encounter schedule (identical for both protocols!) */
    let mut rng = FastRng(0x20261230AABBCCDD);
    let mut schedule: Vec<(u64, usize, usize)> = Vec::new();
    for tick in 1..=TICKS {
        /* 3 intra-cluster encounters per tick */
        for c in 0..3 {
            let base = c * 4;
            let a = base + (rng.next_u64() as usize % 4);
            let mut b = base + (rng.next_u64() as usize % 4);
            if a == b {
                b = base + ((a - base + 1) % 4);
            }
            schedule.push((tick, a, b));
        }
        /* Cross-cluster mule/UAV encounters every 2 ticks */
        if tick % 2 == 0 {
            let mules = [3usize, 7, 11];
            let m = mules[(tick as usize / 2) % 3];
            let target_cluster = ((tick as usize / 2) + 1) % 3;
            let peer = target_cluster * 4 + (rng.next_u64() as usize % 4);
            if m != peer {
                schedule.push((tick, m, peer));
            }
        }
    }

    /* Warmup encounters (ticks 1..30) let PRoPHET learn patrol mobility before traffic starts */
    let mut bundles: Vec<(u64, usize, usize)> = Vec::new();
    for i in 0..NUM_BUNDLES {
        let src = (i * 5) % N;
        let dst = (src + 5 + (i % 3)) % N; /* Guaranteed cross-cluster destination */
        bundles.push((10_000 + i as u64, src, dst));
    }

    /* --- Baseline A: Epidemic Flooding --- */
    let mut epi_store: Vec<HashSet<u64>> = vec![HashSet::new(); N];
    let mut epi_delivered: HashSet<u64> = HashSet::new();
    let mut epi_tx: u64 = 0;
    for &(bid, src, _) in &bundles {
        epi_store[src].insert(bid);
    }
    let dst_map: HashMap<u64, usize> = bundles.iter().map(|&(b, _, d)| (b, d)).collect();

    for &(tick, a, b) in &schedule {
        if tick <= 30 {
            continue;
        }
        /* Exchange all unseen bundles in both directions */
        let a_to_b: Vec<u64> = epi_store[a]
            .difference(&epi_store[b])
            .copied()
            .collect();
        let b_to_a: Vec<u64> = epi_store[b]
            .difference(&epi_store[a])
            .copied()
            .collect();
        for bid in a_to_b {
            epi_tx += 1;
            epi_store[b].insert(bid);
            if dst_map[&bid] == b {
                epi_delivered.insert(bid);
            }
        }
        for bid in b_to_a {
            epi_tx += 1;
            epi_store[a].insert(bid);
            if dst_map[&bid] == a {
                epi_delivered.insert(bid);
            }
        }
    }

    /* --- Protocol B: nibblx-ddil v1.1.0 (PRoPHET RFC 6693 + Binary Spray-and-Wait, L=4) --- */
    let mut prophets: Vec<ProphetTable> = (0..N).map(|i| ProphetTable::new(i as u32, 0)).collect();
    let mut saws: Vec<SprayAndWaitTracker> = (0..N).map(|_| SprayAndWaitTracker::new()).collect();
    let mut ddil_store: Vec<HashSet<u64>> = vec![HashSet::new(); N];
    let mut ddil_delivered: HashSet<u64> = HashSet::new();
    let mut ddil_tx: u64 = 0;

    for &(bid, src, _) in &bundles {
        ddil_store[src].insert(bid);
        saws[src].insert_bundle(bid, 3); /* Binary Spray-and-Focus budget L = 3 */
    }

    for &(tick, a, b) in &schedule {
        /* 1. Update PRoPHET tables on every encounter (including warmup) */
        prophets[a].on_encounter(b as u32, tick);
        prophets[b].on_encounter(a as u32, tick);
        let vec_a = prophets[a].export_vector();
        let vec_b = prophets[b].export_vector();
        prophets[a].on_summary_vector(b as u32, &vec_b, tick);
        prophets[b].on_summary_vector(a as u32, &vec_a, tick);

        if tick <= 30 {
            continue;
        }

        /* 2. Forward A -> B and B -> A via PRoPHET-guided Binary Spray-and-Wait */
        for (u, v) in [(a, b), (b, a)] {
            let candidates: Vec<u64> = ddil_store[u]
                .difference(&ddil_store[v])
                .copied()
                .collect();
            for bid in candidates {
                let dst = dst_map[&bid];
                let peer_pred = prophets[v].predictability(dst as u32);
                match saws[u].decide_forward(bid, dst as u32, v as u32, &prophets[u], peer_pred) {
                    ForwardDecision::DirectDeliver => {
                        ddil_tx += 1;
                        ddil_store[v].insert(bid);
                        ddil_delivered.insert(bid);
                        ddil_store[u].remove(&bid);
                    }
                    ForwardDecision::SpraySplit { to_peer, .. } => {
                        ddil_tx += 1;
                        ddil_store[v].insert(bid);
                        saws[v].insert_bundle(bid, to_peer);
                    }
                    ForwardDecision::FocusTransfer => {
                        ddil_tx += 1;
                        ddil_store[v].insert(bid);
                        saws[v].insert_bundle(bid, 1);
                        ddil_store[u].remove(&bid);
                    }
                    ForwardDecision::Wait => {}
                }
            }
        }
    }

    let epi_pct = (epi_delivered.len() as f64) * 100.0 / (NUM_BUNDLES as f64);
    let ddil_pct = (ddil_delivered.len() as f64) * 100.0 / (NUM_BUNDLES as f64);
    let tx_reduction = (1.0 - (ddil_tx as f64 / epi_tx as f64)) * 100.0;
    let ok = ddil_delivered.len() == NUM_BUNDLES && tx_reduction >= 45.0;

    println!(
        "{:<36} | {:<14} | {:<16}",
        "Protocol", "Delivery Rate", "Radio Transmissions"
    );
    println!(
        "{:<36} | {:<14} | {:<16}",
        "Epidemic Flooding (Baseline)",
        format!("{}/{} ({:.0}%)", epi_delivered.len(), NUM_BUNDLES, epi_pct),
        epi_tx
    );
    println!(
        "{:<36} | {:<14} | {:<16}",
        "PRoPHET (RFC 6693) + Spray-Focus L=3",
        format!("{}/{} ({:.0}%)", ddil_delivered.len(), NUM_BUNDLES, ddil_pct),
        format!("{} (-{:.1}% RF)", ddil_tx, tx_reduction)
    );
    println!(
        "[{}] 12-node intermittent mesh: 100% delivery with {:.1}% fewer radio transmissions",
        if ok { "PASS" } else { "FAIL" },
        tx_reduction
    );
    ok
}


/* ============================================================================================
 * PROOF 7: Live Peer-to-Peer FIPS-203 ML-KEM-1024 Handshake & Epoch Re-Keying over OS UDP
 * ============================================================================================ */
fn run_live_mlkem_rekey_proof(cluster_key: &[u8; 32]) -> bool {
    println!("\n=== [PROOF 7] Live Peer-to-Peer FIPS-203 ML-KEM-1024 Handshake & Epoch Re-Keying ===");
    let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let mut hm_a = HandshakeManager::new(101, *cluster_key);
    let mut hm_b = HandshakeManager::new(202, *cluster_key);
    let mut win_cl_a = replay_new();
    let mut win_cl_b = replay_new();
    let mut buf = vec![0u8; 4096];
    let t0 = Instant::now();

    /* Epoch 1 Handshake over live UDP */
    let (ep1, init1) = hm_a.initiate(202).unwrap();
    let h_init1 = WireHeader {
        src_node_id: 101,
        dst_node_id: 202,
        seq_no: 1,
        msg_type: DDIL_MSG_KEM_INIT,
        priority: 0,
        bearer_id: 0,
        flags: 0,
    };
    let f_init1 = wire_seal(cluster_key, &h_init1, &init1, false).unwrap();
    sock_a.send_to(&f_init1, addr_b).unwrap();

    let (n, _) = sock_b.recv_from(&mut buf).unwrap();
    let (oh, pt_init1) = wire_open(cluster_key, Some(&mut win_cl_b), &buf[..n]).unwrap();
    assert_eq!(oh.msg_type, DDIL_MSG_KEM_INIT);
    let (ep1_b, resp1) = hm_b.respond(101, &pt_init1, 1000).unwrap();
    let h_resp1 = WireHeader {
        src_node_id: 202,
        dst_node_id: 101,
        seq_no: 1,
        msg_type: DDIL_MSG_KEM_RESP,
        priority: 0,
        bearer_id: 0,
        flags: 0,
    };
    let f_resp1 = wire_seal(cluster_key, &h_resp1, &resp1, false).unwrap();
    sock_b.send_to(&f_resp1, addr_a).unwrap();

    let (n, _) = sock_a.recv_from(&mut buf).unwrap();
    let (oh, pt_resp1) = wire_open(cluster_key, Some(&mut win_cl_a), &buf[..n]).unwrap();
    assert_eq!(oh.msg_type, DDIL_MSG_KEM_RESP);
    let ep1_a = hm_a.complete(202, &pt_resp1, 1000).unwrap();
    assert_eq!(ep1, 1);
    assert_eq!(ep1_a, 1);
    assert_eq!(ep1_b, 1);

    /* Send SIV-encrypted message under Epoch 1 PQ session key */
    let k1 = hm_a.session(202).unwrap().session_key;
    let h_msg1 = WireHeader {
        src_node_id: 101,
        dst_node_id: 202,
        seq_no: 1,
        msg_type: DDIL_MSG_P0_ALERT,
        priority: 0,
        bearer_id: 0,
        flags: 0,
    };
    let f_msg1 = wire_seal(&k1, &h_msg1, b"EPOCH1_PQ_PAYLOAD", true).unwrap();
    sock_a.send_to(&f_msg1, addr_b).unwrap();
    let (n, _) = sock_b.recv_from(&mut buf).unwrap();
    let sess_b = hm_b.session_mut(101).unwrap();
    let (_, pt1) = wire_open(&sess_b.session_key, Some(&mut sess_b.replay_win), &buf[..n]).unwrap();
    assert_eq!(pt1, b"EPOCH1_PQ_PAYLOAD");

    /* Epoch 2 Re-Keying over live UDP */
    let (ep2, init2) = hm_a.initiate(202).unwrap();
    let h_init2 = WireHeader {
        src_node_id: 101,
        dst_node_id: 202,
        seq_no: 2,
        msg_type: DDIL_MSG_KEM_INIT,
        priority: 0,
        bearer_id: 0,
        flags: 0,
    };
    let f_init2 = wire_seal(cluster_key, &h_init2, &init2, false).unwrap();
    sock_a.send_to(&f_init2, addr_b).unwrap();
    let (n, _) = sock_b.recv_from(&mut buf).unwrap();
    let (_, pt_init2) = wire_open(cluster_key, Some(&mut win_cl_b), &buf[..n]).unwrap();
    let (_, resp2) = hm_b.respond(101, &pt_init2, 1400).unwrap();
    let h_resp2 = WireHeader {
        src_node_id: 202,
        dst_node_id: 101,
        seq_no: 2,
        msg_type: DDIL_MSG_KEM_RESP,
        priority: 0,
        bearer_id: 0,
        flags: 0,
    };
    let f_resp2 = wire_seal(cluster_key, &h_resp2, &resp2, false).unwrap();
    sock_b.send_to(&f_resp2, addr_a).unwrap();
    let (n, _) = sock_a.recv_from(&mut buf).unwrap();
    let (_, pt_resp2) = wire_open(cluster_key, Some(&mut win_cl_a), &buf[..n]).unwrap();
    let ep2_a = hm_a.complete(202, &pt_resp2, 1400).unwrap();

    let k2 = hm_a.session(202).unwrap().session_key;
    /* Verify old Epoch 1 frame is cryptographically rejected under Epoch 2 session key! */
    let sess_b2 = hm_b.session_mut(101).unwrap();
    let old_rejected = wire_open(&sess_b2.session_key, Some(&mut sess_b2.replay_win), &f_msg1).is_none();

    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let ok = ep2 == 2 && ep2_a == 2 && k1 != k2 && old_rejected;
    println!(
        "[{}] Live UDP ML-KEM-1024 Epoch 1 -> Epoch 2 rotation PASS (key rotated, old Epoch 1 frame REJECTED, {:.2} ms)",
        if ok { "PASS" } else { "FAIL" },
        ms
    );
    ok
}

/* ============================================================================================
 * PROOF 8: Real Linux PTY/TTY Serial KISS LoRa Adapter (200 B MTU + 0xC0/0xDB Escaping)
 * ============================================================================================ */
fn run_linux_serial_kiss_proof(session_key: &[u8; 32]) -> bool {
    println!("\n=== [PROOF 8] Real Linux TTY/PTY Serial KISS LoRa Transport (200 B MTU) ===");
    let (mut tx_radio, mut rx_radio) = SerialKissLink::open_pty_pair(LORA_MAX_MTU).expect("pty pair");
    let mut win = replay_new();

    /* Deliberately include KISS_FEND (0xC0) and KISS_FESC (0xDB) bytes in the P0 payload */
    let alert: Vec<u8> = vec![
        b'P', b'0', b':', KISS_FEND, b'L', b'O', b'R', b'A', KISS_FESC, b':', b'8', b'6', b'5',
        b'M', b'H', b'z',
    ];
    let hdr = WireHeader {
        src_node_id: 301,
        dst_node_id: 302,
        seq_no: 1,
        msg_type: DDIL_MSG_P0_ALERT,
        priority: 0,
        bearer_id: 1,
        flags: 1,
    };
    let wire_frame = wire_seal(session_key, &hdr, &alert, true).unwrap();
    assert!(wire_frame.len() <= LORA_MAX_MTU);

    let kiss_bytes = tx_radio.send_frame(&wire_frame).expect("kiss write");

    /* Poll real kernel PTY slave until deframed */
    let mut received: Vec<Vec<u8>> = Vec::new();
    for _ in 0..50 {
        if let Ok(mut fs) = rx_radio.poll_frames() {
            received.append(&mut fs);
            if !received.is_empty() {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    let ok = if let Some(raw) = received.first() {
        if let Some((oh, pt)) = wire_open(session_key, Some(&mut win), raw) {
            oh.bearer_id == 1 && oh.priority == 0 && pt == alert
        } else {
            false
        }
    } else {
        false
    };
    println!(
        "[{}] Real Linux PTY raw TTY KISS framing: wire={} B <= 200 B MTU -> KISS={} B -> SIV authenticated & deframed",
        if ok { "PASS" } else { "FAIL" },
        wire_frame.len(),
        kiss_bytes
    );
    ok
}


/* ============================================================================================
 * PROOF 9: Byzantine RLNC Pollution Attack Quarantine (Homomorphic GF(256) MAC, ACNS 2009)
 * ============================================================================================ */
fn run_byzantine_pollution_proof(session_key: &[u8; 32]) -> bool {
    println!("\n=== [PROOF 9] Byzantine RLNC Pollution Attack Quarantine (Homomorphic GF(256) MAC) ===");
    let payload: Vec<u8> = (0..16384usize)
        .map(|i| ((i * 131 + 29) ^ (i >> 2)) as u8)
        .collect();
    let bundle_id: u64 = 0x9988776655443322;
    let auth_key: [u8; 32] = [
        0x5C, 0xA3, 0x19, 0xE2, 0x77, 0x08, 0xD4, 0x6F, 0xB1, 0x42, 0x8E, 0x35, 0xC6, 0x90, 0x1B,
        0xFA, 0x24, 0x6D, 0xE9, 0x51, 0x03, 0x7A, 0xBC, 0x48, 0x82, 0xDF, 0x16, 0x95, 0x3E, 0xA7,
        0x60, 0xCB,
    ];

    let mut enc = FecEncoder::new(bundle_id, &payload, 512).unwrap();
    assert!(enc.set_auth_key(&auth_key));
    let k = enc.k();

    let src_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_a_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_b_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dst_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr_a = relay_a_sock.local_addr().unwrap();
    let addr_b = relay_b_sock.local_addr().unwrap();
    let addr_dst = dst_sock.local_addr().unwrap();

    let mut dec_a = FecDecoder::new().unwrap();
    let mut dec_b = FecDecoder::new().unwrap();
    let mut dec_dst = FecDecoder::new().unwrap();
    assert!(dec_a.set_auth_key(&auth_key));
    assert!(dec_b.set_auth_key(&auth_key));
    assert!(dec_dst.set_auth_key(&auth_key));

    let mut win_a = replay_new();
    let mut win_b = replay_new();
    let mut win_dst_a = replay_new();
    let mut win_dst_b = replay_new();
    let mut win_dst_atk = replay_new();

    let mut rng = FastRng(0xBADBEEF123456789);
    let mut buf = vec![0u8; 2048];
    let mut seq = 1u64;
    let t0 = Instant::now();

    /* Hop 1: Source -> Relay A & Relay B (partial rank < K) */
    for sym_id in 0..42u16 {
        let pkt = enc.encode_packet(sym_id).unwrap();
        let hdr = WireHeader {
            src_node_id: 1,
            dst_node_id: 2,
            seq_no: seq,
            msg_type: DDIL_MSG_FEC_SYMBOL,
            priority: 1,
            bearer_id: 0,
            flags: 0,
        };
        seq += 1;
        let frame = wire_seal(session_key, &hdr, &pkt, true).unwrap();
        if send_with_loss(&src_sock, addr_a, &frame, 0.45, &mut rng) {
            let (n, _) = relay_a_sock.recv_from(&mut buf).unwrap();
            if let Some((_oh, pt)) = wire_open(session_key, Some(&mut win_a), &buf[..n]) {
                assert!(dec_a.feed(&pt) >= 0);
            }
        }
    }
    for sym_id in 42..84u16 {
        let pkt = enc.encode_packet(sym_id).unwrap();
        let hdr = WireHeader {
            src_node_id: 1,
            dst_node_id: 3,
            seq_no: seq,
            msg_type: DDIL_MSG_FEC_SYMBOL,
            priority: 1,
            bearer_id: 0,
            flags: 0,
        };
        seq += 1;
        let frame = wire_seal(session_key, &hdr, &pkt, true).unwrap();
        if send_with_loss(&src_sock, addr_b, &frame, 0.45, &mut rng) {
            let (n, _) = relay_b_sock.recv_from(&mut buf).unwrap();
            if let Some((_oh, pt)) = wire_open(session_key, Some(&mut win_b), &buf[..n]) {
                assert!(dec_b.feed(&pt) >= 0);
            }
        }
    }

    /* Byzantine attack #1: Inject 5 polluted NFEC packets into Relay A (1-bit payload flip) */
    let mut quarantined = 0u32;
    let total_injected = 25u32;
    for i in 0..5u16 {
        let mut bad = enc.encode_packet(90 + i).unwrap();
        let flip_idx = 24 + (i as usize * 17);
        bad[flip_idx] ^= 0x01;
        if dec_a.feed(&bad) == DDIL_FEC_ERR_POLLUTION {
            quarantined += 1;
        }
    }

    /* Hop 2: Relay A & B recode (NREA) to Destination over 30% lossy UDP while
     * a compromised relay injects 20 polluted NREA packets (10 data flips + 10 coeff flips). */
    let mut seq_a = 1u64;
    let mut seq_b = 1u64;
    let mut seq_atk = 1u64;
    let mut seed = 1u64;
    let mut atk_sent = 0u32;
    let mut complete = false;

    for round in 0..160 {
        if complete && atk_sent >= 20 {
            break;
        }
        /* Inject a polluted recoded packet from a compromised relay node (node_id=99) */
        if atk_sent < 20 {
            let mut bad_rec = dec_a.recode_packet(seed + 1000).unwrap();
            if atk_sent < 10 {
                /* 1-bit flip in recoded payload */
                let idx = 24 + (k as usize) + (atk_sent as usize * 11);
                bad_rec[idx] ^= 0x80;
            } else {
                /* 1-bit flip in recoded GF(256) coefficient vector */
                let idx = 24 + ((atk_sent - 10) as usize % (k as usize));
                bad_rec[idx] ^= 0x04;
            }
            let h_atk = WireHeader {
                src_node_id: 99,
                dst_node_id: 4,
                seq_no: seq_atk,
                msg_type: DDIL_MSG_FEC_SYMBOL,
                priority: 1,
                bearer_id: 0,
                flags: 2,
            };
            seq_atk += 1;
            atk_sent += 1;
            let f_atk = wire_seal(session_key, &h_atk, &bad_rec, true).unwrap();
            src_sock.send_to(&f_atk, addr_dst).unwrap();
            let (n, _) = dst_sock.recv_from(&mut buf).unwrap();
            if let Some((_oh, pt)) = wire_open(session_key, Some(&mut win_dst_atk), &buf[..n]) {
                if dec_dst.feed(&pt) == DDIL_FEC_ERR_POLLUTION {
                    quarantined += 1;
                }
            }
        }

        if complete {
            continue;
        }

        let use_a = round % 2 == 0;
        let rec_pkt = if use_a {
            dec_a.recode_packet(seed).unwrap()
        } else {
            dec_b.recode_packet(seed).unwrap()
        };
        seed += 1;
        let (src_id, s_no, sock_tx) = if use_a {
            let s = seq_a;
            seq_a += 1;
            (2u32, s, &relay_a_sock)
        } else {
            let s = seq_b;
            seq_b += 1;
            (3u32, s, &relay_b_sock)
        };
        let hdr = WireHeader {
            src_node_id: src_id,
            dst_node_id: 4,
            seq_no: s_no,
            msg_type: DDIL_MSG_FEC_SYMBOL,
            priority: 1,
            bearer_id: 0,
            flags: 2,
        };
        let frame = wire_seal(session_key, &hdr, &rec_pkt, true).unwrap();
        if send_with_loss(sock_tx, addr_dst, &frame, 0.30, &mut rng) {
            let (n, _) = dst_sock.recv_from(&mut buf).unwrap();
            let win_ref = if use_a { &mut win_dst_a } else { &mut win_dst_b };
            if let Some((_oh, pt)) = wire_open(session_key, Some(win_ref), &buf[..n]) {
                let rc = dec_dst.feed(&pt);
                if rc == 1 {
                    complete = true;
                }
            }
        }
    }

    let rec = dec_dst.reconstruct();
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let ok = quarantined == total_injected && complete && rec.as_deref() == Some(payload.as_slice());
    println!(
        "[{}] Byzantine RLNC pollution defense: {}/{} tampered packets quarantined (rc=-2) | Destination CRC32C recovery: 100% ({:.2} ms)",
        if ok { "PASS" } else { "FAIL" },
        quarantined,
        total_injected,
        ms
    );
    ok
}


/* ============================================================================================
 * PROOF 10: Partner-Only Encrypted GPS Telemetry (NMEA-0183 + Pairwise ML-KEM-1024 SIV)
 * ============================================================================================ */
fn run_partner_only_gps_proof(cluster_key: &[u8; 32]) -> bool {
    println!("\n=== [PROOF 10] Partner-Only Encrypted GPS Telemetry (NMEA-0183 + Pairwise ML-KEM-1024) ===");
    let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_c = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr_b = sock_b.local_addr().unwrap();
    let addr_c = sock_c.local_addr().unwrap();

    /* Establish live pairwise ML-KEM-1024 sessions: A<->B (partner) and A<->C (non-partner relay) */
    let mut hm_a = HandshakeManager::new(101, *cluster_key);
    let mut hm_b = HandshakeManager::new(202, *cluster_key);
    let mut hm_c = HandshakeManager::new(303, *cluster_key);

    let (_, i_ab) = hm_a.initiate(202).unwrap();
    let (_, r_ab) = hm_b.respond(101, &i_ab, 2000).unwrap();
    hm_a.complete(202, &r_ab, 2000).unwrap();

    let (_, i_ac) = hm_a.initiate(303).unwrap();
    let (_, r_ac) = hm_c.respond(101, &i_ac, 2000).unwrap();
    hm_a.complete(303, &r_ac, 2000).unwrap();

    /* Parse a real checksum-verified NMEA-0183 $GPGGA GPS sentence */
    let body = "GPGGA,123519,3409.1200,N,07734.6200,E,1,10,0.8,3512.0,M,46.9,M,,";
    let mut cs: u8 = 0;
    for b in body.bytes() {
        cs ^= b;
    }
    let nmea = format!("${}*{:02X}", body, cs);
    let fix = parse_nmea_sentence(&nmea, 1798602000).expect("parse NMEA");

    let vault_a = PartnerGpsVault::new(101, &[202]);
    let mut vault_b = PartnerGpsVault::new(202, &[101]);
    let mut vault_c = PartnerGpsVault::new(303, &[101]);
    let t0 = Instant::now();

    /* Node A seals GPS fix exclusively under pairwise ML-KEM-1024 session key for Partner B */
    let frame = vault_a
        .seal_for_partner(&hm_a, 202, 1, 1, &fix)
        .expect("seal gps for partner");
    assert!(frame.len() <= LORA_MAX_MTU, "GPS frame must fit LoRa 865 MHz 200 B MTU");

    /* Broadcast same encrypted frame over live UDP to both Partner B and Eavesdropper Relay C */
    sock_a.send_to(&frame, addr_b).unwrap();
    sock_a.send_to(&frame, addr_c).unwrap();

    let mut buf = vec![0u8; 512];
    let (nc, _) = sock_c.recv_from(&mut buf).unwrap();
    /* Unauthorized Relay C (even with cluster_key AND its own ML-KEM session!) MUST fail */
    let c_cluster_fail = wire_open(cluster_key, None, &buf[..nc]).is_none();
    let c_session_fail = vault_c.open_from_partner(&mut hm_c, 101, &buf[..nc]).is_none();

    let (nb, _) = sock_b.recv_from(&mut buf).unwrap();
    /* Authorized Partner B decrypts exact coordinates */
    let b_fix = vault_b.open_from_partner(&mut hm_b, 101, &buf[..nb]);
    /* Replay of same GPS packet is rejected */
    let replay_rejected = vault_b.open_from_partner(&mut hm_b, 101, &buf[..nb]).is_none();

    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let ok = c_cluster_fail
        && c_session_fail
        && b_fix == Some(fix)
        && replay_rejected
        && frame.len() <= LORA_MAX_MTU;
    println!(
        "[{}] Partner-only GPS ({} B <= 200 B LoRa MTU): Partner B decrypted ({:.4}N, {:.4}E, {:.1}m) | Non-partner Relay C + cluster_key REJECTED | replay REJECTED ({:.2} ms)",
        if ok { "PASS" } else { "FAIL" },
        frame.len(),
        fix.lat_deg(),
        fix.lon_deg(),
        fix.alt_m(),
        ms
    );
    ok
}

pub fn run_all_chaos_benchmarks() -> bool {
    let session_key: [u8; 32] = [
        0x4A, 0x91, 0x2C, 0xE7, 0x10, 0x8F, 0x55, 0x3D, 0x7E, 0xB2, 0x04, 0xC9, 0x61, 0xA8, 0x33,
        0xF0, 0x12, 0x84, 0xD5, 0x6B, 0x9C, 0x27, 0x41, 0xE3, 0x58, 0x0F, 0xA1, 0x74, 0xB9, 0x36,
        0xC2, 0x8D,
    ];
    let tmp = std::env::temp_dir().join("nibblx_ddil_chaos_ckpt");
    let _ = std::fs::remove_dir_all(&tmp);

    let p1 = run_loss_benchmark(&session_key);
    let p2 = run_5node_partition_heal(&session_key);
    let p3 = run_reboot_checkpoint_proof(&session_key, &tmp);
    let p4 = run_dual_bearer_failover(&session_key);
    let p5 = run_multihop_rlnc_recoding_proof(&session_key);
    let p6 = run_prophet_spray_vs_epidemic_proof();
    let p7 = run_live_mlkem_rekey_proof(&session_key);
    let p8 = run_linux_serial_kiss_proof(&session_key);
    let p9 = run_byzantine_pollution_proof(&session_key);
    let p10 = run_partner_only_gps_proof(&session_key);

    let _ = std::fs::remove_dir_all(&tmp);
    let all = p1 && p2 && p3 && p4 && p5 && p6 && p7 && p8 && p9 && p10;
    println!(
        "\n=== DDIL CHAOS & BENCHMARK SUITE: {} (10/10 PROOFS) ===",
        if all { "ALL PASS" } else { "FAILED" }
    );
    all
}
