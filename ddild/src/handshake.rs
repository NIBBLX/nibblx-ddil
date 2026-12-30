/*
 * nibblx-ddil v1.2.0 — Live Peer-to-Peer FIPS-203 ML-KEM-1024 Handshake & Epoch Re-Keying
 *
 * Zero external crates (`std` only). Provides:
 *   - Ephemeral FIPS-203 ML-KEM-1024 key exchange per peer (NIST Category 5 PQ forward secrecy)
 *   - FIPS-203 Section 7.2 encapsulation key modulus validation before encapsulation
 *   - Domain-separated SHA3-256 session key derivation bound to (cluster_key, ss, epoch, node_ids)
 *   - Automatic epoch rotation with explicit volatile zeroization of superseded keys
 */
use crate::ffi::{
    derive_session_key, mlkem1024_check_ek, mlkem1024_decaps, mlkem1024_encaps, mlkem1024_keygen,
    replay_new, secure_zero, ReplayWindow, MLKEM1024_CT_BYTES, MLKEM1024_PK_BYTES,
};
use std::collections::HashMap;

pub struct PeerSession {
    pub epoch: u64,
    pub session_key: [u8; 32],
    pub established_at_s: u64,
    pub replay_win: ReplayWindow,
}

impl Drop for PeerSession {
    fn drop(&mut self) {
        secure_zero(&mut self.session_key);
    }
}

struct PendingHandshake {
    epoch: u64,
    dk: Vec<u8>,
}

impl Drop for PendingHandshake {
    fn drop(&mut self) {
        secure_zero(&mut self.dk);
    }
}

pub struct HandshakeManager {
    local_node_id: u32,
    cluster_key: [u8; 32],
    sessions: HashMap<u32, PeerSession>,
    pending: HashMap<u32, PendingHandshake>,
}

impl Drop for HandshakeManager {
    fn drop(&mut self) {
        secure_zero(&mut self.cluster_key);
    }
}

impl HandshakeManager {
    pub fn new(local_node_id: u32, cluster_key: [u8; 32]) -> Self {
        Self {
            local_node_id,
            cluster_key,
            sessions: HashMap::new(),
            pending: HashMap::new(),
        }
    }

    pub fn next_epoch_for(&self, peer_id: u32) -> u64 {
        self.sessions
            .get(&peer_id)
            .map(|s| s.epoch.saturating_add(1))
            .unwrap_or(1)
    }

    /* Step 1 (Initiator): Generate ephemeral ML-KEM-1024 (ek, dk) and emit KEM_INIT payload.
     * Wire payload format: epoch(BE64) || ek(1568) = 1576 bytes. */
    pub fn initiate(&mut self, peer_id: u32) -> Option<(u64, Vec<u8>)> {
        let epoch = self.next_epoch_for(peer_id);
        let (ek, dk) = mlkem1024_keygen()?;
        let mut payload = Vec::with_capacity(8 + MLKEM1024_PK_BYTES);
        payload.extend_from_slice(&epoch.to_be_bytes());
        payload.extend_from_slice(&ek);
        self.pending.insert(peer_id, PendingHandshake { epoch, dk });
        Some((epoch, payload))
    }

    /* Step 2 (Responder): Validate peer ek (FIPS-203 Sec 7.2), encapsulate, derive session key,
     * install/rotate PeerSession, and emit KEM_RESP payload: epoch(BE64) || ct(1568) = 1576 bytes. */
    pub fn respond(&mut self, peer_id: u32, init_payload: &[u8], now_s: u64) -> Option<(u64, Vec<u8>)> {
        if init_payload.len() != 8 + MLKEM1024_PK_BYTES {
            return None;
        }
        let epoch = u64::from_be_bytes(init_payload[0..8].try_into().ok()?);
        if let Some(cur) = self.sessions.get(&peer_id) {
            if epoch <= cur.epoch {
                return None; /* Reject stale or replay epoch */
            }
        }
        let ek = &init_payload[8..];
        if !mlkem1024_check_ek(ek) {
            return None;
        }
        let (ct, mut ss) = mlkem1024_encaps(ek)?;
        let sk = derive_session_key(
            &self.cluster_key,
            &ss,
            epoch,
            self.local_node_id,
            peer_id,
        );
        secure_zero(&mut ss);
        let session_key = sk?;

        self.sessions.insert(
            peer_id,
            PeerSession {
                epoch,
                session_key,
                established_at_s: now_s,
                replay_win: replay_new(),
            },
        );

        let mut resp = Vec::with_capacity(8 + MLKEM1024_CT_BYTES);
        resp.extend_from_slice(&epoch.to_be_bytes());
        resp.extend_from_slice(&ct);
        Some((epoch, resp))
    }

    /* Step 3 (Initiator): Decapsulate ct using pending dk, derive identical session key,
     * zeroize dk + ss, and install/rotate PeerSession. */
    pub fn complete(&mut self, peer_id: u32, resp_payload: &[u8], now_s: u64) -> Option<u64> {
        if resp_payload.len() != 8 + MLKEM1024_CT_BYTES {
            return None;
        }
        let epoch = u64::from_be_bytes(resp_payload[0..8].try_into().ok()?);
        if self.pending.get(&peer_id)?.epoch != epoch {
            return None;
        }
        let pending = self.pending.remove(&peer_id)?;
        let ct = &resp_payload[8..];
        let mut ss = mlkem1024_decaps(&pending.dk, ct)?;
        let sk = derive_session_key(
            &self.cluster_key,
            &ss,
            epoch,
            self.local_node_id,
            peer_id,
        );
        secure_zero(&mut ss);
        drop(pending); /* Explicitly zeroize dk */
        let session_key = sk?;

        self.sessions.insert(
            peer_id,
            PeerSession {
                epoch,
                session_key,
                established_at_s: now_s,
                replay_win: replay_new(),
            },
        );
        Some(epoch)
    }

    pub fn session(&self, peer_id: u32) -> Option<&PeerSession> {
        self.sessions.get(&peer_id)
    }

    pub fn session_mut(&mut self, peer_id: u32) -> Option<&mut PeerSession> {
        self.sessions.get_mut(&peer_id)
    }

    pub fn needs_rekey(&self, peer_id: u32, now_s: u64, max_age_s: u64) -> bool {
        match self.sessions.get(&peer_id) {
            None => true,
            Some(s) => now_s.saturating_sub(s.established_at_s) >= max_age_s,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mlkem_handshake_and_epoch_rotation() {
        let cluster = [0x5Au8; 32];
        let mut alice = HandshakeManager::new(101, cluster);
        let mut bob = HandshakeManager::new(202, cluster);

        /* Epoch 1 */
        let (ep1, init1) = alice.initiate(202).expect("init1");
        assert_eq!(ep1, 1);
        let (ep1_b, resp1) = bob.respond(101, &init1, 1000).expect("resp1");
        assert_eq!(ep1_b, 1);
        let ep1_a = alice.complete(202, &resp1, 1000).expect("comp1");
        assert_eq!(ep1_a, 1);

        let key1_a = alice.session(202).unwrap().session_key;
        let key1_b = bob.session(101).unwrap().session_key;
        assert_eq!(key1_a, key1_b);

        /* Epoch 2 rotation */
        assert!(alice.needs_rekey(202, 1600, 300));
        let (ep2, init2) = alice.initiate(202).expect("init2");
        assert_eq!(ep2, 2);
        let (_, resp2) = bob.respond(101, &init2, 1600).expect("resp2");
        /* Stale Epoch 1 response must NOT destroy valid pending Epoch 2 handshake */
        assert_eq!(alice.complete(202, &resp1, 1600), None);
        assert_eq!(alice.complete(202, &resp2, 1600), Some(2));

        let key2_a = alice.session(202).unwrap().session_key;
        let key2_b = bob.session(101).unwrap().session_key;
        assert_eq!(key2_a, key2_b);
        assert_ne!(key1_a, key2_a);
    }
}
