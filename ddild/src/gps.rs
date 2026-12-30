/*
 * nibblx-ddil v1.4.1 — Smart Hot-Plug Partner-Only Encrypted GPS Module
 *                      (NMEA-0183 + Pairwise ML-KEM-1024 SIV + Zero-Crash Supervisor)
 *
 * Zero external crates (`std` only + POSIX termios on Unix). Implements:
 *   - Strict NMEA-0183 XOR checksum verification (*XX) and $GPGGA/$GNGGA + $GPRMC/$GNRMC parsing
 *   - Compact 32-byte fixed-point binary GpsFix wire payload (fits 120 B padded LoRa 865 MHz MTU)
 *   - GpsSupervisor: activates ONLY when real GPS hardware is present and emitting valid NMEA-0183.
 *     Safely tolerates missing hardware at boot, mid-run USB/UART unplug (EIO/ENXIO/ENODEV/EOF),
 *     garbage serial bytes, and stale satellite fixes (>30s) without ever crashing the daemon.
 *   - PartnerGpsVault: enforces explicit partner allowlist and seals/opens DDIL_MSG_GPS_FIX frames
 *     EXCLUSIVELY under each partner's pairwise FIPS-203 ML-KEM-1024 session key (never cluster_key).
 */
use crate::ffi::{
    secure_zero, wire_open, wire_seal, WireHeader, DDIL_MSG_GPS_FIX, DDIL_WIRE_KEY_SIZE,
};
use crate::handshake::HandshakeManager;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

pub const GPS_FIX_WIRE_SIZE: usize = 32;
pub const GPS_STALE_AFTER_S: u64 = 30;
const GPS_MAGIC: [u8; 4] = *b"NGPS";
const GPS_REPROBE_INTERVAL_S: u64 = 3;

const AUTO_GPS_CANDIDATES: &[&str] = &[
    "/dev/ttyACM0",
    "/dev/ttyACM1",
    "/dev/ttyUSB0",
    "/dev/ttyUSB1",
    "/dev/ttyAMA0",
    "/dev/serial0",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct GpsFix {
    pub lat_e7: i32,      /* Latitude in 1e-7 degrees (-900_000_000 .. +900_000_000) */
    pub lon_e7: i32,      /* Longitude in 1e-7 degrees (-1_800_000_000 .. +1_800_000_000) */
    pub alt_dm: i32,      /* Altitude in decimeters (0.1 m) */
    pub speed_cms: u16,   /* Ground speed in cm/s */
    pub course_cdeg: u16, /* Course over ground in 0.01 degrees (0..35999) */
    pub fix_quality: u8,  /* 0=invalid, 1=GPS, 2=DGPS, etc. */
    pub sats: u8,         /* Satellites in use */
    pub timestamp_s: u64, /* Unix epoch seconds */
}

impl GpsFix {
    pub fn to_bytes(&self) -> [u8; GPS_FIX_WIRE_SIZE] {
        let mut out = [0u8; GPS_FIX_WIRE_SIZE];
        out[0..4].copy_from_slice(&GPS_MAGIC);
        out[4..8].copy_from_slice(&self.lat_e7.to_be_bytes());
        out[8..12].copy_from_slice(&self.lon_e7.to_be_bytes());
        out[12..16].copy_from_slice(&self.alt_dm.to_be_bytes());
        out[16..18].copy_from_slice(&self.speed_cms.to_be_bytes());
        out[18..20].copy_from_slice(&self.course_cdeg.to_be_bytes());
        out[20] = self.fix_quality;
        out[21] = self.sats;
        out[22] = 0;
        out[23] = 0;
        out[24..32].copy_from_slice(&self.timestamp_s.to_be_bytes());
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() != GPS_FIX_WIRE_SIZE || buf[0..4] != GPS_MAGIC {
            return None;
        }
        let lat_e7 = i32::from_be_bytes(buf[4..8].try_into().ok()?);
        let lon_e7 = i32::from_be_bytes(buf[8..12].try_into().ok()?);
        if !(-900_000_000..=900_000_000).contains(&lat_e7)
            || !(-1_800_000_000..=1_800_000_000).contains(&lon_e7)
        {
            return None;
        }
        Some(Self {
            lat_e7,
            lon_e7,
            alt_dm: i32::from_be_bytes(buf[12..16].try_into().ok()?),
            speed_cms: u16::from_be_bytes(buf[16..18].try_into().ok()?),
            course_cdeg: u16::from_be_bytes(buf[18..20].try_into().ok()?),
            fix_quality: buf[20],
            sats: buf[21],
            timestamp_s: u64::from_be_bytes(buf[24..32].try_into().ok()?),
        })
    }

    pub fn lat_deg(&self) -> f64 {
        (self.lat_e7 as f64) / 1e7
    }

    pub fn lon_deg(&self) -> f64 {
        (self.lon_e7 as f64) / 1e7
    }

    pub fn alt_m(&self) -> f64 {
        (self.alt_dm as f64) / 10.0
    }
}

/* Verify NMEA-0183 '$body*XX' XOR checksum */
pub fn verify_nmea_checksum(sentence: &str) -> Option<&str> {
    let trimmed = sentence.trim();
    let without_dollar = trimmed.strip_prefix('$')?;
    let (body, hex) = without_dollar.split_once('*')?;
    if hex.len() < 2 {
        return None;
    }
    let expected = u8::from_str_radix(&hex[..2], 16).ok()?;
    let mut calc: u8 = 0;
    for b in body.bytes() {
        calc ^= b;
    }
    if calc == expected {
        Some(body)
    } else {
        None
    }
}

/* Parse NMEA ddmm.mmmm (lat) or dddmm.mmmm (lon) + hemisphere into 1e-7 degrees */
fn parse_nmea_coord(field: &str, hemi: &str, is_lon: bool) -> Option<i32> {
    let deg_digits = if is_lon { 3 } else { 2 };
    if field.len() < deg_digits + 2 {
        return None;
    }
    let deg: f64 = field[..deg_digits].parse().ok()?;
    let min: f64 = field[deg_digits..].parse().ok()?;
    let mut val = deg + (min / 60.0);
    match hemi {
        "N" | "E" => {}
        "S" | "W" => val = -val,
        _ => return None,
    }
    let scaled = (val * 1e7).round() as i64;
    let limit = if is_lon { 1_800_000_000 } else { 900_000_000 };
    if scaled < -limit || scaled > limit {
        return None;
    }
    Some(scaled as i32)
}

/* Parse a verified $GPGGA/$GNGGA or $GPRMC/$GNRMC NMEA-0183 sentence */
pub fn parse_nmea_sentence(sentence: &str, now_s: u64) -> Option<GpsFix> {
    let body = verify_nmea_checksum(sentence)?;
    let fields: Vec<&str> = body.split(',').collect();
    if fields.is_empty() {
        return None;
    }
    match fields[0] {
        "GPGGA" | "GNGGA" if fields.len() >= 10 => {
            let quality: u8 = fields[6].parse().ok()?;
            if quality == 0 {
                return None;
            }
            let lat_e7 = parse_nmea_coord(fields[2], fields[3], false)?;
            let lon_e7 = parse_nmea_coord(fields[4], fields[5], true)?;
            let sats: u8 = fields[7].parse().unwrap_or(0);
            let alt_m: f64 = fields[9].parse().unwrap_or(0.0);
            Some(GpsFix {
                lat_e7,
                lon_e7,
                alt_dm: (alt_m * 10.0).round() as i32,
                speed_cms: 0,
                course_cdeg: 0,
                fix_quality: quality,
                sats,
                timestamp_s: now_s,
            })
        }
        "GPRMC" | "GNRMC" if fields.len() >= 9 => {
            if fields[2] != "A" {
                return None;
            }
            let lat_e7 = parse_nmea_coord(fields[3], fields[4], false)?;
            let lon_e7 = parse_nmea_coord(fields[5], fields[6], true)?;
            let knots: f64 = fields[7].parse().unwrap_or(0.0);
            let course: f64 = fields[8].parse().unwrap_or(0.0);
            let speed_cms = (knots * 51.4444).round().clamp(0.0, 65535.0) as u16;
            let course_cdeg = (course * 100.0).round().clamp(0.0, 35999.0) as u16;
            Some(GpsFix {
                lat_e7,
                lon_e7,
                alt_dm: 0,
                speed_cms,
                course_cdeg,
                fix_quality: 1,
                sats: 0,
                timestamp_s: now_s,
            })
        }
        _ => None,
    }
}

/*
 * PartnerGpsVault:
 * Enforces strict partner-only GPS confidentiality.
 *   - Outgoing fixes are encrypted ONLY with the partner's pairwise ML-KEM-1024 session key.
 *   - Incoming DDIL_MSG_GPS_FIX frames are accepted ONLY from allowlisted partner IDs AND
 *     ONLY if they authenticate under that partner's pairwise ML-KEM-1024 session key.
 */
pub struct PartnerGpsVault {
    local_node_id: u32,
    allowed_partners: HashSet<u32>,
    partner_fixes: HashMap<u32, GpsFix>,
}

impl PartnerGpsVault {
    pub fn new(local_node_id: u32, partners: &[u32]) -> Self {
        let mut allowed_partners = HashSet::new();
        for &p in partners {
            if p != local_node_id && p != 0 {
                allowed_partners.insert(p);
            }
        }
        Self {
            local_node_id,
            allowed_partners,
            partner_fixes: HashMap::new(),
        }
    }

    pub fn is_partner(&self, peer_id: u32) -> bool {
        self.allowed_partners.contains(&peer_id)
    }

    pub fn partner_ids(&self) -> Vec<u32> {
        let mut ids: Vec<u32> = self.allowed_partners.iter().copied().collect();
        ids.sort_unstable();
        ids
    }

    pub fn seal_for_partner(
        &self,
        hs: &HandshakeManager,
        partner_id: u32,
        seq_no: u64,
        bearer_id: u8,
        fix: &GpsFix,
    ) -> Option<Vec<u8>> {
        if !self.is_partner(partner_id) {
            return None;
        }
        let sess = hs.session(partner_id)?;
        let mut raw = fix.to_bytes();
        let hdr = WireHeader {
            src_node_id: self.local_node_id,
            dst_node_id: partner_id,
            seq_no,
            msg_type: DDIL_MSG_GPS_FIX,
            priority: 0,
            bearer_id,
            flags: 0x04, /* bit 2 = partner-only pairwise PQ telemetry */
        };
        let frame = wire_seal(&sess.session_key, &hdr, &raw, true);
        secure_zero(&mut raw);
        frame
    }

    pub fn open_from_partner(
        &mut self,
        hs: &mut HandshakeManager,
        src_node_id: u32,
        frame: &[u8],
    ) -> Option<GpsFix> {
        if !self.is_partner(src_node_id) {
            return None;
        }
        let sess = hs.session_mut(src_node_id)?;
        let (hdr, mut pt) = wire_open(&sess.session_key, Some(&mut sess.replay_win), frame)?;
        let ok = hdr.msg_type == DDIL_MSG_GPS_FIX
            && hdr.src_node_id == src_node_id
            && hdr.dst_node_id == self.local_node_id;
        let parsed = if ok { GpsFix::from_bytes(&pt) } else { None };
        secure_zero(&mut pt);
        if let Some(fix) = parsed {
            self.partner_fixes.insert(src_node_id, fix);
            Some(fix)
        } else {
            None
        }
    }

    pub fn last_fix(&self, partner_id: u32) -> Option<GpsFix> {
        self.partner_fixes.get(&partner_id).copied()
    }
}

impl Drop for PartnerGpsVault {
    fn drop(&mut self) {
        for fix in self.partner_fixes.values_mut() {
            *fix = GpsFix::default();
        }
        self.partner_fixes.clear();
    }
}

/* Optional real Linux serial NMEA-0183 GPS receiver reader (/dev/ttyACM* / /dev/ttyUSB*) */
#[cfg(unix)]
mod unix_gps_tty {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::unix::io::AsRawFd;

    const O_NONBLOCK: i32 = 0x800;
    const F_GETFL: i32 = 3;
    const F_SETFL: i32 = 4;
    const TCSANOW: i32 = 0;
    const CS8: u32 = 0x00000030;
    const CREAD: u32 = 0x00000080;
    const CLOCAL: u32 = 0x00000800;
    const B9600: u32 = 0x0000000D;
    const B38400: u32 = 0x0000000F;
    const B115200: u32 = 0x00001002;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Termios {
        c_iflag: u32,
        c_oflag: u32,
        c_cflag: u32,
        c_lflag: u32,
        c_line: u8,
        c_cc: [u8; 32],
        c_ispeed: u32,
        c_ospeed: u32,
    }

    extern "C" {
        fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
        fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
        fn cfmakeraw(termios_p: *mut Termios);
        fn cfsetispeed(termios_p: *mut Termios, speed: u32) -> i32;
        fn cfsetospeed(termios_p: *mut Termios, speed: u32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }

    pub fn open_nmea_serial(path: &str, baud: u32) -> io::Result<File> {
        let f = OpenOptions::new().read(true).open(path)?;
        let fd = f.as_raw_fd();
        unsafe {
            let mut tio: Termios = std::mem::zeroed();
            if tcgetattr(fd, &mut tio) == 0 {
                cfmakeraw(&mut tio);
                tio.c_cflag |= CS8 | CREAD | CLOCAL;
                let speed = match baud {
                    38400 => B38400,
                    115200 => B115200,
                    _ => B9600,
                };
                let _ = cfsetispeed(&mut tio, speed);
                let _ = cfsetospeed(&mut tio, speed);
                let _ = tcsetattr(fd, TCSANOW, &tio);
            }
            let flags = fcntl(fd, F_GETFL);
            if flags >= 0 {
                let _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
            }
        }
        Ok(f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpsPollResult {
    Fix(GpsFix),
    NoData,
    Disconnected,
}

pub struct SerialGpsReader {
    device_path: String,
    file: File,
    line_buf: Vec<u8>,
}

impl SerialGpsReader {
    #[cfg(unix)]
    pub fn open(device_path: &str, baud: u32) -> io::Result<Self> {
        let file = unix_gps_tty::open_nmea_serial(device_path, baud)?;
        Ok(Self {
            device_path: device_path.to_string(),
            file,
            line_buf: Vec::with_capacity(256),
        })
    }

    #[cfg(not(unix))]
    pub fn open(device_path: &str, _baud: u32) -> io::Result<Self> {
        let file = File::open(device_path)?;
        Ok(Self {
            device_path: device_path.to_string(),
            file,
            line_buf: Vec::with_capacity(256),
        })
    }

    pub fn device_path(&self) -> &str {
        &self.device_path
    }

    pub fn poll_status(&mut self, now_s: u64) -> GpsPollResult {
        /* If the underlying device node vanished (USB unplug), detach immediately */
        if !Path::new(&self.device_path).exists() {
            return GpsPollResult::Disconnected;
        }
        let mut tmp = [0u8; 512];
        let mut latest = None;
        loop {
            match self.file.read(&mut tmp) {
                Ok(0) => {
                    return match latest {
                        Some(fix) => GpsPollResult::Fix(fix),
                        None => GpsPollResult::NoData,
                    };
                }
                Ok(n) => {
                    for &b in &tmp[..n] {
                        if b == b'\n' {
                            if let Ok(line) = std::str::from_utf8(&self.line_buf) {
                                if let Some(fix) = parse_nmea_sentence(line, now_s) {
                                    latest = Some(fix);
                                }
                            }
                            self.line_buf.clear();
                        } else if self.line_buf.len() < 256 {
                            self.line_buf.push(b);
                        }
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return GpsPollResult::Disconnected,
            }
        }
        match latest {
            Some(fix) => GpsPollResult::Fix(fix),
            None => GpsPollResult::NoData,
        }
    }
}

/*
 * GpsSupervisor:
 * Smart plug-and-play lifecycle manager for GPS hardware.
 *   - Disabled: no GPS configured -> stays completely dormant (zero syscalls).
 *   - Standby: GPS configured (explicit path or "auto") but hardware not attached yet;
 *     probes safely every 3s without crashing or spamming logs.
 *   - Active: hardware attached; parses NMEA-0183 fixes, expires stale fixes (>30s),
 *     and cleanly detaches to Standby on USB/UART unplug without affecting the daemon.
 */
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpsState {
    Disabled,
    Standby,
    Active,
}

pub struct GpsSupervisor {
    mode: GpsMode,
    baud: u32,
    exclude_serial: Option<String>,
    reader: Option<SerialGpsReader>,
    last_fix: Option<GpsFix>,
    last_probe_s: u64,
    announced_standby: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum GpsMode {
    Disabled,
    Explicit(String),
    Auto,
}

impl GpsSupervisor {
    pub fn new(gps_serial: Option<&str>, baud: u32, exclude_lora_serial: Option<&str>) -> Self {
        let mode = match gps_serial {
            None => GpsMode::Disabled,
            Some(s) if s.eq_ignore_ascii_case("auto") => GpsMode::Auto,
            Some(path) => GpsMode::Explicit(path.to_string()),
        };
        let mut sup = Self {
            mode,
            baud,
            exclude_serial: exclude_lora_serial.map(|s| s.to_string()),
            reader: None,
            last_fix: None,
            last_probe_s: 0,
            announced_standby: false,
        };
        /* Attempt initial non-fatal attach; if hardware is absent, stay safely in Standby */
        sup.try_attach(0);
        sup
    }

    pub fn state(&self) -> GpsState {
        match (&self.mode, &self.reader) {
            (GpsMode::Disabled, _) => GpsState::Disabled,
            (_, Some(_)) => GpsState::Active,
            (_, None) => GpsState::Standby,
        }
    }

    pub fn active_device(&self) -> Option<&str> {
        self.reader.as_ref().map(|r| r.device_path())
    }

    fn try_attach(&mut self, now_s: u64) {
        if self.reader.is_some() || self.mode == GpsMode::Disabled {
            return;
        }
        self.last_probe_s = now_s;
        let candidates: Vec<String> = match &self.mode {
            GpsMode::Disabled => return,
            GpsMode::Explicit(p) => vec![p.clone()],
            GpsMode::Auto => AUTO_GPS_CANDIDATES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        };

        for dev in candidates {
            if self.exclude_serial.as_deref() == Some(dev.as_str()) {
                continue;
            }
            if !Path::new(&dev).exists() {
                continue;
            }
            if let Ok(reader) = SerialGpsReader::open(&dev, self.baud) {
                println!(
                    "[ddild] GPS module detected & activated on {} @ {} baud",
                    dev, self.baud
                );
                self.reader = Some(reader);
                self.announced_standby = false;
                return;
            }
        }

        if !self.announced_standby {
            println!("[ddild] GPS hardware not present; GPS module staying dormant (standby)");
            self.announced_standby = true;
        }
    }

    /*
     * Poll GPS hardware safely. Never panics.
     * Returns Some(GpsFix) ONLY if GPS hardware is attached AND has a fresh (<30s) valid fix.
     */
    pub fn poll(&mut self, now_s: u64) -> Option<GpsFix> {
        if self.mode == GpsMode::Disabled {
            return None;
        }

        if self.reader.is_none() {
            if now_s.saturating_sub(self.last_probe_s) >= GPS_REPROBE_INTERVAL_S {
                self.try_attach(now_s);
            }
            if self.reader.is_none() {
                return None;
            }
        }

        let res = self.reader.as_mut().unwrap().poll_status(now_s);
        match res {
            GpsPollResult::Fix(fix) => {
                self.last_fix = Some(fix);
            }
            GpsPollResult::NoData => {}
            GpsPollResult::Disconnected => {
                if let Some(r) = self.reader.take() {
                    println!(
                        "[ddild] GPS module detached ({}); pausing GPS safely without error",
                        r.device_path()
                    );
                }
                self.last_fix = None;
                self.last_probe_s = now_s;
                self.announced_standby = true;
                return None;
            }
        }

        /* Expire stale fix if satellite signal lost for > GPS_STALE_AFTER_S */
        if let Some(fix) = self.last_fix {
            if now_s.saturating_sub(fix.timestamp_s) <= GPS_STALE_AFTER_S {
                return Some(fix);
            }
            self.last_fix = None;
        }
        None
    }
}

impl Drop for GpsSupervisor {
    fn drop(&mut self) {
        self.last_fix = None;
        self.reader = None;
    }
}

#[allow(dead_code)]
pub const GPS_KEY_BYTES: usize = DDIL_WIRE_KEY_SIZE;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn nmea_with_checksum(body: &str) -> String {
        let mut cs: u8 = 0;
        for b in body.bytes() {
            cs ^= b;
        }
        format!("${}*{:02X}", body, cs)
    }

    #[test]
    fn test_nmea_gpgga_and_gnrmc_parsing() {
        let gga = nmea_with_checksum(
            "GPGGA,123519,2321.6800,N,08519.8600,E,1,08,0.9,651.4,M,46.9,M,,",
        );
        let fix = parse_nmea_sentence(&gga, 1798600000).expect("valid GPGGA");
        assert!((fix.lat_deg() - 23.3613333).abs() < 1e-5);
        assert!((fix.lon_deg() - 85.3310000).abs() < 1e-5);
        assert!((fix.alt_m() - 651.4).abs() < 0.11);
        assert_eq!(fix.sats, 8);
        assert_eq!(fix.fix_quality, 1);

        let rmc = nmea_with_checksum(
            "GNRMC,123519,A,3409.1200,N,07734.6200,E,12.5,084.4,301226,003.1,W",
        );
        let fix2 = parse_nmea_sentence(&rmc, 1798600001).expect("valid GNRMC");
        assert!((fix2.lat_deg() - 34.1520).abs() < 1e-4);
        assert!((fix2.lon_deg() - 77.5770).abs() < 1e-4);
        assert!(fix2.speed_cms > 600);
        assert_eq!(fix2.course_cdeg, 8440);
    }

    #[test]
    fn test_nmea_bad_checksum_rejected() {
        let bad = "$GPGGA,123519,2321.6800,N,08519.8600,E,1,08,0.9,651.4,M,46.9,M,,*FF";
        assert!(parse_nmea_sentence(bad, 1000).is_none());
    }

    #[test]
    fn test_gps_fix_binary_roundtrip() {
        let orig = GpsFix {
            lat_e7: 341_525_860,
            lon_e7: 775_770_490,
            alt_dm: 35000,
            speed_cms: 420,
            course_cdeg: 18050,
            fix_quality: 1,
            sats: 11,
            timestamp_s: 1798601234,
        };
        let bytes = orig.to_bytes();
        assert_eq!(bytes.len(), GPS_FIX_WIRE_SIZE);
        assert_eq!(GpsFix::from_bytes(&bytes), Some(orig));
    }

    #[test]
    fn test_partner_vault_allowlist_and_isolation() {
        let cluster_key = [0x33u8; 32];
        let mut hm_a = HandshakeManager::new(101, cluster_key);
        let mut hm_b = HandshakeManager::new(202, cluster_key);
        let mut hm_c = HandshakeManager::new(303, cluster_key);

        let (_, i_ab) = hm_a.initiate(202).unwrap();
        let (_, r_ab) = hm_b.respond(101, &i_ab, 100).unwrap();
        hm_a.complete(202, &r_ab, 100).unwrap();

        let (_, i_ac) = hm_a.initiate(303).unwrap();
        let (_, r_ac) = hm_c.respond(101, &i_ac, 100).unwrap();
        hm_a.complete(303, &r_ac, 100).unwrap();

        let vault_a = PartnerGpsVault::new(101, &[202]);
        let mut vault_b = PartnerGpsVault::new(202, &[101]);
        let mut vault_c = PartnerGpsVault::new(303, &[101]);

        let fix = GpsFix {
            lat_e7: 341_520_000,
            lon_e7: 775_770_000,
            alt_dm: 35120,
            speed_cms: 150,
            course_cdeg: 9000,
            fix_quality: 1,
            sats: 9,
            timestamp_s: 1798600555,
        };

        assert!(vault_a.seal_for_partner(&hm_a, 303, 1, 0, &fix).is_none());
        let frame = vault_a.seal_for_partner(&hm_a, 202, 1, 0, &fix).unwrap();
        assert!(vault_c.open_from_partner(&mut hm_c, 101, &frame).is_none());
        assert!(wire_open(&cluster_key, None, &frame).is_none());

        let dec = vault_b.open_from_partner(&mut hm_b, 101, &frame).unwrap();
        assert_eq!(dec, fix);
        assert_eq!(vault_b.last_fix(101), Some(fix));
        assert!(vault_b.open_from_partner(&mut hm_b, 101, &frame).is_none());
    }

    #[test]
    fn test_gps_supervisor_missing_device_and_hot_unplug_never_crash() {
        /* 1. Disabled when not configured */
        let mut sup_off = GpsSupervisor::new(None, 9600, None);
        assert_eq!(sup_off.state(), GpsState::Disabled);
        assert!(sup_off.poll(1000).is_none());

        /* 2. Missing hardware stays cleanly in Standby without panic */
        let tmp = std::env::temp_dir().join("nibblx_ddil_hotplug_gps.nmea");
        let _ = std::fs::remove_file(&tmp);
        let path_str = tmp.to_string_lossy().to_string();

        let mut sup = GpsSupervisor::new(Some(&path_str), 9600, None);
        assert_eq!(sup.state(), GpsState::Standby);
        assert!(sup.poll(1000).is_none());

        /* 3. Hot-plug: device appears with garbage + valid NMEA -> auto-activates */
        {
            let mut f = File::create(&tmp).unwrap();
            let gga = nmea_with_checksum(
                "GPGGA,123519,3409.1200,N,07734.6200,E,1,09,0.9,3512.0,M,46.9,M,,",
            );
            writeln!(f, "NOISE_GARBAGE_BYTES_###").unwrap();
            writeln!(f, "{}", gga).unwrap();
        }
        /* After 3s reprobe interval, supervisor auto-attaches and yields valid fix */
        let fix = sup.poll(1005).expect("auto-attach and read fix");
        assert_eq!(sup.state(), GpsState::Active);
        assert!((fix.lat_deg() - 34.1520).abs() < 1e-4);

        /* 4. Stale fix expiry (>30s without new fix returns None) */
        assert!(sup.poll(1040).is_none());

        /* 5. Hot-unplug: device disappears mid-run -> safely detaches to Standby, zero crash */
        std::fs::remove_file(&tmp).unwrap();
        assert!(sup.poll(1041).is_none());
        assert_eq!(sup.state(), GpsState::Standby);
    }
}
