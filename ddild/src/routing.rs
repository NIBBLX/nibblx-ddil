/*
 * nibblx-ddil v1.1.0 — Research-Paper DTN Mesh Routing Engine
 *
 * Zero external dependencies (`std` only). Implements:
 *   1. PRoPHET Probabilistic Routing (IRTF RFC 6693, Lindgren et al., Aug 2012)
 *      - Direct encounter delivery predictability update (P_init = 0.75)
 *      - Time-based exponential aging (gamma = 0.999 per time unit)
 *      - Transitive relay predictability update (beta = 0.9)
 *   2. Binary Spray-and-Focus (Spyropoulos, Psounis, Raghavendra,
 *      ACM SIGCOMM WDTN 2005 + IEEE PerCom Workshops 2007)
 *      - Spray phase (n > 1): binary split floor(n/2) guided by PRoPHET predictability
 *      - Focus phase (n == 1): custody transfer (0 kept, 1 moved — no new copies)
 *        when peer has strictly higher PRoPHET predictability by >= FOCUS_MARGIN
 */
use std::collections::HashMap;

pub const PROPHET_P_INIT: f64 = 0.75;
pub const PROPHET_BETA: f64 = 0.9;
pub const PROPHET_GAMMA: f64 = 0.999;
pub const FOCUS_MARGIN: f64 = 0.08;

#[derive(Clone, Debug)]
pub struct ProphetTable {
    local_id: u32,
    last_age_tick: u64,
    preds: HashMap<u32, f64>,
}

impl ProphetTable {
    pub fn new(local_id: u32, start_tick: u64) -> Self {
        Self {
            local_id,
            last_age_tick: start_tick,
            preds: HashMap::new(),
        }
    }

    /* RFC 6693 Eq. 2: P(a, b) = P(a, b)_old * gamma^k */
    pub fn age(&mut self, now_tick: u64) {
        if now_tick <= self.last_age_tick {
            return;
        }
        let elapsed = (now_tick - self.last_age_tick).min(100_000) as i32;
        let factor = PROPHET_GAMMA.powi(elapsed);
        for val in self.preds.values_mut() {
            *val *= factor;
        }
        self.preds.retain(|_, v| *v >= 1e-6);
        self.last_age_tick = now_tick;
    }

    /* RFC 6693 Eq. 1: P(a, b) = P(a, b)_old + (1 - P(a, b)_old) * P_init */
    pub fn on_encounter(&mut self, peer_id: u32, now_tick: u64) {
        self.age(now_tick);
        if peer_id == self.local_id {
            return;
        }
        let old = self.preds.get(&peer_id).copied().unwrap_or(0.0);
        let updated = old + (1.0 - old) * PROPHET_P_INIT;
        self.preds.insert(peer_id, updated.min(1.0));
    }

    /* RFC 6693 PRoPHETv2 Eq. 3: P(a, c) = max(P(a, c)_old, P(a, b) * P(b, c) * beta) */
    pub fn on_summary_vector(&mut self, peer_id: u32, peer_vec: &[(u32, f64)], now_tick: u64) {
        self.age(now_tick);
        let p_ab = self.predictability(peer_id);
        if p_ab <= 0.0 {
            return;
        }
        for &(dest_id, p_bc) in peer_vec {
            if dest_id == self.local_id || dest_id == peer_id || p_bc <= 0.0 {
                continue;
            }
            let old = self.preds.get(&dest_id).copied().unwrap_or(0.0);
            let updated = old.max(p_ab * p_bc * PROPHET_BETA);
            self.preds.insert(dest_id, updated.min(1.0));
        }
    }

    pub fn predictability(&self, dest_id: u32) -> f64 {
        if dest_id == self.local_id {
            1.0
        } else {
            self.preds.get(&dest_id).copied().unwrap_or(0.0)
        }
    }

    pub fn export_vector(&self) -> Vec<(u32, f64)> {
        self.preds.iter().map(|(&k, &v)| (k, v)).collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardDecision {
    DirectDeliver,
    SpraySplit { to_peer: u16, kept: u16 },
    FocusTransfer,
    Wait,
}

/* Binary Spray-and-Focus (Spyropoulos et al., SIGCOMM '05 / PerCom '07) guided by PRoPHET */
#[derive(Clone, Debug, Default)]
pub struct SprayAndWaitTracker {
    copies: HashMap<u64, u16>,
}

impl SprayAndWaitTracker {
    pub fn new() -> Self {
        Self {
            copies: HashMap::new(),
        }
    }

    pub fn insert_bundle(&mut self, bundle_id: u64, initial_copies: u16) {
        self.copies.insert(bundle_id, initial_copies.max(1));
    }

    pub fn remaining_copies(&self, bundle_id: u64) -> u16 {
        self.copies.get(&bundle_id).copied().unwrap_or(0)
    }

    pub fn remove_bundle(&mut self, bundle_id: u64) {
        self.copies.remove(&bundle_id);
    }

    pub fn decide_forward(
        &mut self,
        bundle_id: u64,
        dst_node_id: u32,
        peer_id: u32,
        local_prophet: &ProphetTable,
        peer_pred_for_dst: f64,
    ) -> ForwardDecision {
        let n = match self.copies.get(&bundle_id).copied() {
            Some(c) if c > 0 => c,
            _ => return ForwardDecision::Wait,
        };

        /* Always deliver directly if encountered peer IS the destination */
        if peer_id == dst_node_id {
            self.copies.remove(&bundle_id);
            return ForwardDecision::DirectDeliver;
        }

        let local_pred = local_prophet.predictability(dst_node_id);

        /* Focus phase (n == 1): transfer single-copy custody (no copy duplication)
         * only when peer has strictly higher PRoPHET predictability by >= FOCUS_MARGIN. */
        if n <= 1 {
            if peer_pred_for_dst > local_pred + FOCUS_MARGIN {
                self.copies.remove(&bundle_id);
                return ForwardDecision::FocusTransfer;
            }
            return ForwardDecision::Wait;
        }

        /* Spray phase (n > 1): binary split floor(n/2) copies when peer has higher predictability
         * or during cold-start dispersion. */
        if peer_pred_for_dst > local_pred || (local_pred < 0.05 && peer_pred_for_dst >= 0.0) {
            let to_peer = n / 2;
            let kept = n - to_peer;
            self.copies.insert(bundle_id, kept);
            ForwardDecision::SpraySplit { to_peer, kept }
        } else {
            ForwardDecision::Wait
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prophet_rfc6693_equations() {
        let mut a = ProphetTable::new(1, 0);
        let mut b = ProphetTable::new(2, 0);

        /* Direct encounter: P(1,2) = 0 + (1 - 0) * 0.75 = 0.75 */
        a.on_encounter(2, 1);
        assert!((a.predictability(2) - 0.75).abs() < 1e-9);

        /* B encounters C(3): P(2,3) = 0.75 */
        b.on_encounter(3, 1);
        assert!((b.predictability(3) - 0.75).abs() < 1e-9);

        /* Transitive update: P(1,3) = 0 + (1 - 0) * 0.75 * 0.75 * 0.9 = 0.50625 */
        let b_vec = b.export_vector();
        a.on_summary_vector(2, &b_vec, 1);
        assert!((a.predictability(3) - 0.50625).abs() < 1e-9);

        /* Aging after 100 ticks: P(1,2) = 0.75 * 0.999^100 */
        a.age(101);
        let expected_aged = 0.75 * PROPHET_GAMMA.powi(100);
        assert!((a.predictability(2) - expected_aged).abs() < 1e-9);
    }

    #[test]
    fn test_binary_spray_and_focus() {
        let mut a = ProphetTable::new(1, 0);
        a.on_encounter(2, 1);
        let mut saw = SprayAndWaitTracker::new();
        saw.insert_bundle(99, 4);

        /* Spray phase: split 2/2 then 1/1 */
        let d1 = saw.decide_forward(99, 3, 2, &a, 0.60);
        assert_eq!(d1, ForwardDecision::SpraySplit { to_peer: 2, kept: 2 });
        assert_eq!(saw.remaining_copies(99), 2);

        let d2 = saw.decide_forward(99, 3, 4, &a, 0.80);
        assert_eq!(d2, ForwardDecision::SpraySplit { to_peer: 1, kept: 1 });
        assert_eq!(saw.remaining_copies(99), 1);

        /* Focus phase (n == 1): refuse peer with weak predictability (0.10 <= 0.0 + 0.15) */
        let d3 = saw.decide_forward(99, 3, 5, &a, 0.03);
        assert_eq!(d3, ForwardDecision::Wait);

        /* Focus phase (n == 1): transfer custody to strong mule peer (0.85 > 0.0 + 0.15) */
        let d4 = saw.decide_forward(99, 3, 6, &a, 0.85);
        assert_eq!(d4, ForwardDecision::FocusTransfer);
        assert_eq!(saw.remaining_copies(99), 0);
    }
}
