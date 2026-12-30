use std::ptr;

pub const DDIL_CRDT_BUCKETS: usize = 16;
pub const DDIL_CRDT_HASH_LEN: usize = 32;
pub const DDIL_WIRE_KEY_SIZE: usize = 32;
pub const DDIL_WIRE_HEADER_SIZE: usize = 24;
pub const DDIL_WIRE_TAG_SIZE: usize = 32;
pub const DDIL_FEC_AUTH_KEY_SIZE: usize = 32;
pub const DDIL_FEC_ERR_POLLUTION: i32 = -2;

pub const MLKEM1024_PK_BYTES: usize = 1568;
pub const MLKEM1024_SK_BYTES: usize = 3168;
pub const MLKEM1024_CT_BYTES: usize = 1568;
pub const MLKEM1024_SS_BYTES: usize = 32;

pub const DDIL_MSG_BEACON: u8 = 1;
pub const DDIL_MSG_MERKLE_DIGEST: u8 = 2;
pub const DDIL_MSG_FEC_SYMBOL: u8 = 3;
pub const DDIL_MSG_BUNDLE_ACK: u8 = 4;
pub const DDIL_MSG_P0_ALERT: u8 = 5;
pub const DDIL_MSG_KEM_INIT: u8 = 6;
pub const DDIL_MSG_KEM_RESP: u8 = 7;
pub const DDIL_MSG_GPS_FIX: u8 = 8;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FecStatus {
    pub bundle_id: u64,
    pub payload_len: u32,
    pub payload_crc32c: u32,
    pub k: u16,
    pub symbol_size: u16,
    pub rank: u16,
    pub complete: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MerkleDigest {
    pub root: [u8; DDIL_CRDT_HASH_LEN],
    pub buckets: [[u8; DDIL_CRDT_HASH_LEN]; DDIL_CRDT_BUCKETS],
    pub entry_count: u32,
}

impl Default for MerkleDigest {
    fn default() -> Self {
        Self {
            root: [0u8; DDIL_CRDT_HASH_LEN],
            buckets: [[0u8; DDIL_CRDT_HASH_LEN]; DDIL_CRDT_BUCKETS],
            entry_count: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WireHeader {
    pub src_node_id: u32,
    pub dst_node_id: u32,
    pub seq_no: u64,
    pub msg_type: u8,
    pub priority: u8,
    pub bearer_id: u8,
    pub flags: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ReplayWindow {
    pub max_seq: u64,
    pub bitmap: u64,
    pub initialized: u8,
}

#[repr(C)]
struct OpaqueFecEncoder {
    _private: [u8; 0],
}
#[repr(C)]
struct OpaqueFecDecoder {
    _private: [u8; 0],
}
#[repr(C)]
struct OpaqueCrdtStore {
    _private: [u8; 0],
}

extern "C" {
    /* core-fec */
    fn ddil_fec_encoder_create(
        bundle_id: u64,
        payload: *const u8,
        payload_len: u32,
        symbol_size: u16,
    ) -> *mut OpaqueFecEncoder;
    fn ddil_fec_encoder_destroy(enc: *mut OpaqueFecEncoder);
    fn ddil_fec_encoder_set_auth_key(
        enc: *mut OpaqueFecEncoder,
        auth_key: *const u8,
    ) -> i32;
    fn ddil_fec_encoder_k(enc: *const OpaqueFecEncoder) -> u16;
    fn ddil_fec_encoder_packet_size(enc: *const OpaqueFecEncoder) -> usize;
    fn ddil_fec_encode_packet(
        enc: *const OpaqueFecEncoder,
        symbol_id: u16,
        out_packet: *mut u8,
        out_cap: usize,
    ) -> usize;

    fn ddil_fec_decoder_create() -> *mut OpaqueFecDecoder;
    fn ddil_fec_decoder_destroy(dec: *mut OpaqueFecDecoder);
    fn ddil_fec_decoder_set_auth_key(
        dec: *mut OpaqueFecDecoder,
        auth_key: *const u8,
    ) -> i32;
    fn ddil_fec_decoder_feed(dec: *mut OpaqueFecDecoder, packet: *const u8, packet_len: usize)
        -> i32;
    fn ddil_fec_decoder_recode_packet_size(dec: *const OpaqueFecDecoder) -> usize;
    fn ddil_fec_decoder_recode(
        dec: *const OpaqueFecDecoder,
        seed: u64,
        out_packet: *mut u8,
        out_cap: usize,
    ) -> usize;
    fn ddil_fec_decoder_status(dec: *const OpaqueFecDecoder, out_status: *mut FecStatus) -> i32;
    fn ddil_fec_decoder_reconstruct(
        dec: *const OpaqueFecDecoder,
        out_payload: *mut u8,
        out_cap: usize,
    ) -> usize;
    fn ddil_fec_decoder_export(
        dec: *const OpaqueFecDecoder,
        out_buf: *mut u8,
        out_cap: usize,
    ) -> usize;
    fn ddil_fec_decoder_import(buf: *const u8, buf_len: usize) -> *mut OpaqueFecDecoder;

    /* core-crdt */
    fn ddil_crdt_create(node_id: u32) -> *mut OpaqueCrdtStore;
    fn ddil_crdt_destroy(store: *mut OpaqueCrdtStore);
    fn ddil_crdt_put(
        store: *mut OpaqueCrdtStore,
        key: *const u8,
        key_len: usize,
        val: *const u8,
        val_len: usize,
        now_ms: u64,
    ) -> i32;
    fn ddil_crdt_delete(
        store: *mut OpaqueCrdtStore,
        key: *const u8,
        key_len: usize,
        now_ms: u64,
    ) -> i32;
    fn ddil_crdt_merkle_digest(
        store: *const OpaqueCrdtStore,
        out_digest: *mut MerkleDigest,
    ) -> i32;
    fn ddil_crdt_diff_buckets(
        local_digest: *const MerkleDigest,
        remote_digest: *const MerkleDigest,
    ) -> u16;
    fn ddil_crdt_export_delta(
        store: *const OpaqueCrdtStore,
        bucket_mask: u16,
        out_buf: *mut u8,
        out_cap: usize,
    ) -> usize;
    fn ddil_crdt_merge_delta(
        store: *mut OpaqueCrdtStore,
        delta_buf: *const u8,
        delta_len: usize,
        now_ms: u64,
    ) -> i32;
    fn ddil_crdt_live_count(store: *const OpaqueCrdtStore) -> u32;

    /* core-wire + PQC */
    fn ddil_replay_init(win: *mut ReplayWindow);
    fn ddil_wire_seal(
        session_key: *const u8,
        hdr: *const WireHeader,
        plaintext: *const u8,
        plaintext_len: usize,
        pad_to_bucket: i32,
        out_frame: *mut u8,
        out_cap: usize,
    ) -> usize;
    fn ddil_wire_open(
        session_key: *const u8,
        win: *mut ReplayWindow,
        frame: *const u8,
        frame_len: usize,
        out_hdr: *mut WireHeader,
        out_plaintext: *mut u8,
        out_cap: usize,
        out_plaintext_len: *mut usize,
    ) -> i32;
    fn ddil_wire_derive_session_key(
        cluster_key: *const u8,
        kem_shared_secret: *const u8,
        epoch: u64,
        node_a: u32,
        node_b: u32,
        out_session_key: *mut u8,
    ) -> i32;
    fn ddil_wire_pq_self_check() -> i32;
    fn tc_mlkem1024_check_ek(pk: *const u8) -> i32;
    fn tc_mlkem1024_keygen(pk: *mut u8, sk: *mut u8) -> i32;
    fn tc_mlkem1024_encaps(pk: *const u8, ct: *mut u8, ss: *mut u8) -> i32;
    fn tc_mlkem1024_decaps(sk: *const u8, ct: *const u8, ss: *mut u8) -> i32;
    fn tc_siv_seal(
        key32: *const u8,
        aad: *const u8,
        aad_len: usize,
        pt: *const u8,
        pt_len: usize,
        ct_out: *mut u8,
        tag32_out: *mut u8,
    ) -> i32;
    fn tc_siv_open(
        key32: *const u8,
        aad: *const u8,
        aad_len: usize,
        ct: *const u8,
        ct_len: usize,
        tag32_in: *const u8,
        pt_out: *mut u8,
    ) -> i32;
    fn tc_sha3_256(data: *const u8, len: usize, out32: *mut u8);
    fn tc_secure_zero(ptr: *mut std::ffi::c_void, len: usize);
}

pub struct FecEncoder {
    raw: *mut OpaqueFecEncoder,
}
unsafe impl Send for FecEncoder {}

impl FecEncoder {
    pub fn new(bundle_id: u64, payload: &[u8], symbol_size: u16) -> Option<Self> {
        let raw = unsafe {
            ddil_fec_encoder_create(bundle_id, payload.as_ptr(), payload.len() as u32, symbol_size)
        };
        if raw.is_null() {
            None
        } else {
            Some(Self { raw })
        }
    }

    pub fn set_auth_key(&mut self, key: &[u8; DDIL_FEC_AUTH_KEY_SIZE]) -> bool {
        unsafe { ddil_fec_encoder_set_auth_key(self.raw, key.as_ptr()) == 0 }
    }

    pub fn k(&self) -> u16 {
        unsafe { ddil_fec_encoder_k(self.raw) }
    }

    pub fn encode_packet(&self, symbol_id: u16) -> Option<Vec<u8>> {
        let sz = unsafe { ddil_fec_encoder_packet_size(self.raw) };
        if sz == 0 {
            return None;
        }
        let mut buf = vec![0u8; sz];
        let n = unsafe { ddil_fec_encode_packet(self.raw, symbol_id, buf.as_mut_ptr(), buf.len()) };
        if n == sz {
            Some(buf)
        } else {
            None
        }
    }
}

impl Drop for FecEncoder {
    fn drop(&mut self) {
        unsafe { ddil_fec_encoder_destroy(self.raw) };
    }
}

pub struct FecDecoder {
    raw: *mut OpaqueFecDecoder,
}
unsafe impl Send for FecDecoder {}

impl FecDecoder {
    pub fn new() -> Option<Self> {
        let raw = unsafe { ddil_fec_decoder_create() };
        if raw.is_null() {
            None
        } else {
            Some(Self { raw })
        }
    }

    pub fn set_auth_key(&mut self, key: &[u8; DDIL_FEC_AUTH_KEY_SIZE]) -> bool {
        unsafe { ddil_fec_decoder_set_auth_key(self.raw, key.as_ptr()) == 0 }
    }

    pub fn feed(&mut self, packet: &[u8]) -> i32 {
        unsafe { ddil_fec_decoder_feed(self.raw, packet.as_ptr(), packet.len()) }
    }

    pub fn recode_packet(&self, seed: u64) -> Option<Vec<u8>> {
        let sz = unsafe { ddil_fec_decoder_recode_packet_size(self.raw) };
        if sz == 0 {
            return None;
        }
        let mut buf = vec![0u8; sz];
        let n = unsafe { ddil_fec_decoder_recode(self.raw, seed, buf.as_mut_ptr(), buf.len()) };
        if n == sz {
            Some(buf)
        } else {
            None
        }
    }

    pub fn status(&self) -> Option<FecStatus> {
        let mut st = FecStatus::default();
        if unsafe { ddil_fec_decoder_status(self.raw, &mut st) } == 0 {
            Some(st)
        } else {
            None
        }
    }

    pub fn reconstruct(&self) -> Option<Vec<u8>> {
        let st = self.status()?;
        if st.complete == 0 {
            return None;
        }
        let mut out = vec![0u8; st.payload_len as usize];
        let n = unsafe { ddil_fec_decoder_reconstruct(self.raw, out.as_mut_ptr(), out.len()) };
        if n == out.len() {
            Some(out)
        } else {
            None
        }
    }

    pub fn export_checkpoint(&self) -> Option<Vec<u8>> {
        let sz = unsafe { ddil_fec_decoder_export(self.raw, ptr::null_mut(), 0) };
        if sz == 0 {
            return None;
        }
        let mut buf = vec![0u8; sz];
        let n = unsafe { ddil_fec_decoder_export(self.raw, buf.as_mut_ptr(), buf.len()) };
        if n == sz {
            Some(buf)
        } else {
            None
        }
    }

    pub fn import_checkpoint(buf: &[u8]) -> Option<Self> {
        let raw = unsafe { ddil_fec_decoder_import(buf.as_ptr(), buf.len()) };
        if raw.is_null() {
            None
        } else {
            Some(Self { raw })
        }
    }
}

impl Drop for FecDecoder {
    fn drop(&mut self) {
        unsafe { ddil_fec_decoder_destroy(self.raw) };
    }
}

pub struct CrdtStore {
    raw: *mut OpaqueCrdtStore,
}
unsafe impl Send for CrdtStore {}

impl CrdtStore {
    pub fn new(node_id: u32) -> Option<Self> {
        let raw = unsafe { ddil_crdt_create(node_id) };
        if raw.is_null() {
            None
        } else {
            Some(Self { raw })
        }
    }

    pub fn put(&mut self, key: &[u8], val: &[u8], now_ms: u64) -> bool {
        unsafe {
            ddil_crdt_put(
                self.raw,
                key.as_ptr(),
                key.len(),
                val.as_ptr(),
                val.len(),
                now_ms,
            ) == 0
        }
    }

    pub fn delete(&mut self, key: &[u8], now_ms: u64) -> bool {
        unsafe { ddil_crdt_delete(self.raw, key.as_ptr(), key.len(), now_ms) == 0 }
    }

    pub fn merkle_digest(&self) -> MerkleDigest {
        let mut d = MerkleDigest::default();
        unsafe {
            ddil_crdt_merkle_digest(self.raw, &mut d);
        }
        d
    }

    pub fn diff_buckets(local: &MerkleDigest, remote: &MerkleDigest) -> u16 {
        unsafe { ddil_crdt_diff_buckets(local, remote) }
    }

    pub fn export_delta(&self, bucket_mask: u16) -> Vec<u8> {
        let sz = unsafe { ddil_crdt_export_delta(self.raw, bucket_mask, ptr::null_mut(), 0) };
        if sz == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u8; sz];
        let n = unsafe { ddil_crdt_export_delta(self.raw, bucket_mask, buf.as_mut_ptr(), buf.len()) };
        buf.truncate(n);
        buf
    }

    pub fn merge_delta(&mut self, delta: &[u8], now_ms: u64) -> i32 {
        unsafe { ddil_crdt_merge_delta(self.raw, delta.as_ptr(), delta.len(), now_ms) }
    }

    pub fn live_count(&self) -> u32 {
        unsafe { ddil_crdt_live_count(self.raw) }
    }
}

impl Drop for CrdtStore {
    fn drop(&mut self) {
        unsafe { ddil_crdt_destroy(self.raw) };
    }
}

pub fn replay_new() -> ReplayWindow {
    let mut win = ReplayWindow::default();
    unsafe { ddil_replay_init(&mut win) };
    win
}

pub fn wire_seal(
    key: &[u8; DDIL_WIRE_KEY_SIZE],
    hdr: &WireHeader,
    plaintext: &[u8],
    pad_to_bucket: bool,
) -> Option<Vec<u8>> {
    let cap = DDIL_WIRE_HEADER_SIZE + DDIL_WIRE_TAG_SIZE + plaintext.len() + 2048;
    let mut out = vec![0u8; cap];
    let n = unsafe {
        ddil_wire_seal(
            key.as_ptr(),
            hdr,
            plaintext.as_ptr(),
            plaintext.len(),
            if pad_to_bucket { 1 } else { 0 },
            out.as_mut_ptr(),
            out.len(),
        )
    };
    if n == 0 {
        None
    } else {
        out.truncate(n);
        Some(out)
    }
}

pub fn wire_open(
    key: &[u8; DDIL_WIRE_KEY_SIZE],
    win: Option<&mut ReplayWindow>,
    frame: &[u8],
) -> Option<(WireHeader, Vec<u8>)> {
    let mut hdr = WireHeader::default();
    let mut out = vec![0u8; frame.len()];
    let mut pt_len: usize = 0;
    let win_ptr = match win {
        Some(w) => w as *mut ReplayWindow,
        None => ptr::null_mut(),
    };
    let rc = unsafe {
        ddil_wire_open(
            key.as_ptr(),
            win_ptr,
            frame.as_ptr(),
            frame.len(),
            &mut hdr,
            out.as_mut_ptr(),
            out.len(),
            &mut pt_len,
        )
    };
    if rc == 0 {
        out.truncate(pt_len);
        Some((hdr, out))
    } else {
        None
    }
}

pub fn pq_self_check() -> bool {
    unsafe { ddil_wire_pq_self_check() == 0 }
}

pub fn mlkem1024_check_ek(ek: &[u8]) -> bool {
    if ek.len() != MLKEM1024_PK_BYTES {
        return false;
    }
    unsafe { tc_mlkem1024_check_ek(ek.as_ptr()) == 0 }
}

pub fn mlkem1024_keygen() -> Option<(Vec<u8>, Vec<u8>)> {
    let mut ek = vec![0u8; MLKEM1024_PK_BYTES];
    let mut dk = vec![0u8; MLKEM1024_SK_BYTES];
    let rc = unsafe { tc_mlkem1024_keygen(ek.as_mut_ptr(), dk.as_mut_ptr()) };
    if rc == 0 {
        Some((ek, dk))
    } else {
        secure_zero(&mut dk);
        None
    }
}

pub fn mlkem1024_encaps(ek: &[u8]) -> Option<(Vec<u8>, [u8; MLKEM1024_SS_BYTES])> {
    if ek.len() != MLKEM1024_PK_BYTES {
        return None;
    }
    let mut ct = vec![0u8; MLKEM1024_CT_BYTES];
    let mut ss = [0u8; MLKEM1024_SS_BYTES];
    let rc = unsafe { tc_mlkem1024_encaps(ek.as_ptr(), ct.as_mut_ptr(), ss.as_mut_ptr()) };
    if rc == 0 {
        Some((ct, ss))
    } else {
        secure_zero(&mut ss);
        None
    }
}

pub fn mlkem1024_decaps(dk: &[u8], ct: &[u8]) -> Option<[u8; MLKEM1024_SS_BYTES]> {
    if dk.len() != MLKEM1024_SK_BYTES || ct.len() != MLKEM1024_CT_BYTES {
        return None;
    }
    let mut ss = [0u8; MLKEM1024_SS_BYTES];
    let rc = unsafe { tc_mlkem1024_decaps(dk.as_ptr(), ct.as_ptr(), ss.as_mut_ptr()) };
    if rc == 0 {
        Some(ss)
    } else {
        secure_zero(&mut ss);
        None
    }
}

pub fn derive_session_key(
    cluster_key: &[u8; DDIL_WIRE_KEY_SIZE],
    kem_ss: &[u8; MLKEM1024_SS_BYTES],
    epoch: u64,
    node_a: u32,
    node_b: u32,
) -> Option<[u8; DDIL_WIRE_KEY_SIZE]> {
    let mut out = [0u8; DDIL_WIRE_KEY_SIZE];
    let rc = unsafe {
        ddil_wire_derive_session_key(
            cluster_key.as_ptr(),
            kem_ss.as_ptr(),
            epoch,
            node_a,
            node_b,
            out.as_mut_ptr(),
        )
    };
    if rc == 0 {
        Some(out)
    } else {
        secure_zero(&mut out);
        None
    }
}

pub fn siv_seal_blob(key: &[u8; 32], aad: &[u8], pt: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0u8; 32 + pt.len()];
    let (tag_out, ct_out) = out.split_at_mut(32);
    let rc = unsafe {
        tc_siv_seal(
            key.as_ptr(),
            aad.as_ptr(),
            aad.len(),
            pt.as_ptr(),
            pt.len(),
            ct_out.as_mut_ptr(),
            tag_out.as_mut_ptr(),
        )
    };
    if rc == 0 {
        Some(out)
    } else {
        None
    }
}

pub fn siv_open_blob(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 32 {
        return None;
    }
    let (tag_in, ct_in) = blob.split_at(32);
    let mut pt = vec![0u8; ct_in.len()];
    let rc = unsafe {
        tc_siv_open(
            key.as_ptr(),
            aad.as_ptr(),
            aad.len(),
            ct_in.as_ptr(),
            ct_in.len(),
            tag_in.as_ptr(),
            pt.as_mut_ptr(),
        )
    };
    if rc == 0 {
        Some(pt)
    } else {
        secure_zero(&mut pt);
        None
    }
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { tc_sha3_256(data.as_ptr(), data.len(), out.as_mut_ptr()) };
    out
}

pub fn secure_zero(buf: &mut [u8]) {
    if !buf.is_empty() {
        unsafe { tc_secure_zero(buf.as_mut_ptr() as *mut std::ffi::c_void, buf.len()) };
    }
}
