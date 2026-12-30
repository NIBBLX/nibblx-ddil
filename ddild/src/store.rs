use crate::ffi::{secure_zero, siv_open_blob, siv_seal_blob, FecDecoder};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct QueuedBundle {
    pub bundle_id: u64,
    pub priority: u8, /* 0 = P0 critical .. 3 = P3 bulk */
    pub dst_node_id: u32,
    pub ttl_epoch_s: u64,
    pub symbol_size: u16,
    pub payload: Vec<u8>,
}

pub struct PersistentStore {
    dir: PathBuf,
    seal_key: [u8; 32],
}

impl Drop for PersistentStore {
    fn drop(&mut self) {
        secure_zero(&mut self.seal_key);
    }
}

impl PersistentStore {
    pub fn new(dir: &Path, seal_key: [u8; 32]) -> std::io::Result<Self> {
        fs::create_dir_all(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            seal_key,
        })
    }

    fn write_atomic_0600(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        let tmp = path.with_extension("tmp");
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        /* Sync parent directory metadata for power-loss durability */
        if let Some(parent) = path.parent() {
            if let Ok(dir_f) = File::open(parent) {
                let _ = dir_f.sync_all();
            }
        }
        Ok(())
    }

    pub fn save_checkpoint(&self, bundle_id: u64, dec: &FecDecoder) -> std::io::Result<()> {
        let mut raw = dec
            .export_checkpoint()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "empty decoder"))?;
        let aad = format!("DDIL-CKPT-{}", bundle_id);
        let sealed = siv_seal_blob(&self.seal_key, aad.as_bytes(), &raw)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "siv seal failed"));
        secure_zero(&mut raw);
        let sealed = sealed?;
        let path = self.dir.join(format!("ckpt_{:016x}.siv", bundle_id));
        Self::write_atomic_0600(&path, &sealed)
    }

    pub fn load_checkpoint(&self, bundle_id: u64) -> Option<FecDecoder> {
        let path = self.dir.join(format!("ckpt_{:016x}.siv", bundle_id));
        let sealed = fs::read(&path).ok()?;
        let aad = format!("DDIL-CKPT-{}", bundle_id);
        let mut raw = siv_open_blob(&self.seal_key, aad.as_bytes(), &sealed)?;
        let dec = FecDecoder::import_checkpoint(&raw);
        secure_zero(&mut raw);
        dec
    }

    pub fn remove_checkpoint(&self, bundle_id: u64) {
        let path = self.dir.join(format!("ckpt_{:016x}.siv", bundle_id));
        let _ = fs::remove_file(path);
    }

    pub fn save_queued_bundle(&self, b: &QueuedBundle) -> std::io::Result<()> {
        let mut raw = Vec::with_capacity(24 + b.payload.len());
        raw.extend_from_slice(&b.bundle_id.to_be_bytes());
        raw.push(b.priority);
        raw.push(0);
        raw.extend_from_slice(&b.symbol_size.to_be_bytes());
        raw.extend_from_slice(&b.dst_node_id.to_be_bytes());
        raw.extend_from_slice(&b.ttl_epoch_s.to_be_bytes());
        raw.extend_from_slice(&b.payload);

        let aad = format!("DDIL-QBND-{}", b.bundle_id);
        let sealed = siv_seal_blob(&self.seal_key, aad.as_bytes(), &raw)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "siv seal failed"));
        secure_zero(&mut raw);
        let sealed = sealed?;
        let path = self.dir.join(format!("q_{:02}_{:016x}.siv", b.priority, b.bundle_id));
        Self::write_atomic_0600(&path, &sealed)
    }

    pub fn load_all_queued(&self, now_epoch_s: u64) -> Vec<QueuedBundle> {
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return out;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("q_") || !name.ends_with(".siv") {
                continue;
            }
            let Ok(sealed) = fs::read(entry.path()) else {
                continue;
            };
            let parts: Vec<&str> = name.trim_end_matches(".siv").split('_').collect();
            if parts.len() != 3 {
                continue;
            }
            let Ok(bid) = u64::from_str_radix(parts[2], 16) else {
                continue;
            };
            let aad = format!("DDIL-QBND-{}", bid);
            let Some(mut raw) = siv_open_blob(&self.seal_key, aad.as_bytes(), &sealed) else {
                continue;
            };
            if raw.len() < 24 {
                secure_zero(&mut raw);
                continue;
            }
            let bundle_id = u64::from_be_bytes(raw[0..8].try_into().unwrap());
            let priority = raw[8];
            let symbol_size = u16::from_be_bytes(raw[10..12].try_into().unwrap());
            let dst_node_id = u32::from_be_bytes(raw[12..16].try_into().unwrap());
            let ttl_epoch_s = u64::from_be_bytes(raw[16..24].try_into().unwrap());
            if ttl_epoch_s > 0 && now_epoch_s > ttl_epoch_s {
                let _ = fs::remove_file(entry.path());
                secure_zero(&mut raw);
                continue;
            }
            let payload = raw[24..].to_vec();
            secure_zero(&mut raw);
            out.push(QueuedBundle {
                bundle_id,
                priority,
                dst_node_id,
                ttl_epoch_s,
                symbol_size,
                payload,
            });
        }
        /* Strict priority ordering: P0 first, then P1, P2, P3 */
        out.sort_by_key(|b| (b.priority, b.bundle_id));
        out
    }

    pub fn remove_queued_bundle(&self, priority: u8, bundle_id: u64) {
        let path = self.dir.join(format!("q_{:02}_{:016x}.siv", priority, bundle_id));
        let _ = fs::remove_file(path);
    }
}
