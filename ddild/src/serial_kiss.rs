/*
 * nibblx-ddil v1.3.0 — Linux Serial / UART KISS Framing Transport for LoRa & Tactical Radios
 *
 * Zero external crates (`std` only + POSIX libc termios/PTY syscalls on Unix). Implements:
 *   - AX.25 / TNC KISS byte-stuffing framing (FEND=0xC0, FESC=0xDB, TFEND=0xDC, TFESC=0xDD)
 *   - Streaming stateful KissDeframer resilient to line noise and fragmented serial reads
 *   - Strict LoRa 865 MHz 200-byte MTU enforcement on Bearer 1
 *   - Real Linux /dev/ttyUSB* / /dev/ttyACM* / PTY raw 8N1 serial device support with explicit
 *     POSIX baud-rate configuration (9600 / 57600 / 115200) and CS8 | CREAD | CLOCAL
 */
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};

pub const KISS_FEND: u8 = 0xC0;
pub const KISS_FESC: u8 = 0xDB;
pub const KISS_TFEND: u8 = 0xDC;
pub const KISS_TFESC: u8 = 0xDD;
pub const KISS_CMD_DATA: u8 = 0x00;
pub const LORA_MAX_MTU: usize = 200;

pub fn kiss_encode(payload: &[u8], max_mtu: usize) -> Option<Vec<u8>> {
    if payload.is_empty() || payload.len() > max_mtu {
        return None;
    }
    let mut out = Vec::with_capacity(payload.len() + 16);
    out.push(KISS_FEND);
    out.push(KISS_CMD_DATA);
    for &b in payload {
        match b {
            KISS_FEND => {
                out.push(KISS_FESC);
                out.push(KISS_TFEND);
            }
            KISS_FESC => {
                out.push(KISS_FESC);
                out.push(KISS_TFESC);
            }
            _ => out.push(b),
        }
    }
    out.push(KISS_FEND);
    Some(out)
}

#[derive(Default)]
pub struct KissDeframer {
    in_frame: bool,
    escaped: bool,
    buf: Vec<u8>,
}

impl KissDeframer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        for &b in bytes {
            if b == KISS_FEND {
                if self.in_frame && self.buf.len() > 1 && (self.buf[0] & 0x0F) == KISS_CMD_DATA {
                    frames.push(self.buf[1..].to_vec());
                }
                self.buf.clear();
                self.in_frame = true;
                self.escaped = false;
                continue;
            }
            if !self.in_frame {
                continue;
            }
            if self.escaped {
                self.escaped = false;
                let unescaped = match b {
                    KISS_TFEND => KISS_FEND,
                    KISS_TFESC => KISS_FESC,
                    other => other,
                };
                if self.buf.len() < 2048 {
                    self.buf.push(unescaped);
                }
            } else if b == KISS_FESC {
                self.escaped = true;
            } else if self.buf.len() < 2048 {
                self.buf.push(b);
            }
        }
        frames
    }
}

#[cfg(unix)]
mod unix_tty {
    use std::ffi::{CStr, CString};
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    const O_RDWR: i32 = 2;
    const O_NOCTTY: i32 = 0x100;
    const O_NONBLOCK: i32 = 0x800;
    const F_GETFL: i32 = 3;
    const F_SETFL: i32 = 4;
    const TCSANOW: i32 = 0;

    /* Linux termios c_cflag & standard baud constants */
    const CS8: u32 = 0x00000030;
    const CREAD: u32 = 0x00000080;
    const CLOCAL: u32 = 0x00000800;
    const B9600: u32 = 0x0000000D;
    const B57600: u32 = 0x00001001;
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
        fn cfsetispeed(termios_p: *mut Termios, speed: u32) -> i32;
        fn cfsetospeed(termios_p: *mut Termios, speed: u32) -> i32;
        fn cfmakeraw(termios_p: *mut Termios);
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn posix_openpt(flags: i32) -> i32;
        fn grantpt(fd: i32) -> i32;
        fn unlockpt(fd: i32) -> i32;
        fn ptsname(fd: i32) -> *const i8;
        fn close(fd: i32) -> i32;
    }

    fn baud_to_speed(baud: u32) -> u32 {
        match baud {
            9600 => B9600,
            57600 => B57600,
            _ => B115200,
        }
    }

    pub fn configure_raw_nonblocking(file: &File, baud: u32) -> io::Result<()> {
        let fd = file.as_raw_fd();
        unsafe {
            let mut tio: Termios = std::mem::zeroed();
            if tcgetattr(fd, &mut tio) == 0 {
                cfmakeraw(&mut tio);
                tio.c_cflag |= CS8 | CREAD | CLOCAL;
                let spd = baud_to_speed(baud);
                let _ = cfsetispeed(&mut tio, spd);
                let _ = cfsetospeed(&mut tio, spd);
                let _ = tcsetattr(fd, TCSANOW, &tio);
            }
            let flags = fcntl(fd, F_GETFL);
            if flags >= 0 {
                let _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
            }
        }
        Ok(())
    }

    pub fn open_pty_files(baud: u32) -> io::Result<(File, File)> {
        unsafe {
            let master_fd = posix_openpt(O_RDWR | O_NOCTTY);
            if master_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            if grantpt(master_fd) != 0 || unlockpt(master_fd) != 0 {
                close(master_fd);
                return Err(io::Error::last_os_error());
            }
            let name_ptr = ptsname(master_fd);
            if name_ptr.is_null() {
                close(master_fd);
                return Err(io::Error::last_os_error());
            }
            let slave_path = CStr::from_ptr(name_ptr).to_string_lossy().into_owned();
            let _ = CString::new(slave_path.as_str());
            let master = File::from_raw_fd(master_fd);
            let slave = OpenOptions::new().read(true).write(true).open(&slave_path)?;
            configure_raw_nonblocking(&master, baud)?;
            configure_raw_nonblocking(&slave, baud)?;
            Ok((master, slave))
        }
    }
}

pub struct SerialKissLink {
    file: File,
    deframer: KissDeframer,
    max_mtu: usize,
}

impl SerialKissLink {
    pub fn open(device_path: &str, baud: u32, max_mtu: usize) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(device_path)?;
        #[cfg(unix)]
        unix_tty::configure_raw_nonblocking(&file, baud)?;
        Ok(Self {
            file,
            deframer: KissDeframer::new(),
            max_mtu,
        })
    }

    #[cfg(unix)]
    pub fn open_pty_pair(max_mtu: usize) -> io::Result<(Self, Self)> {
        let (master, slave) = unix_tty::open_pty_files(115200)?;
        Ok((
            Self {
                file: master,
                deframer: KissDeframer::new(),
                max_mtu,
            },
            Self {
                file: slave,
                deframer: KissDeframer::new(),
                max_mtu,
            },
        ))
    }

    pub fn send_frame(&mut self, payload: &[u8]) -> io::Result<usize> {
        let encoded = kiss_encode(payload, self.max_mtu)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "frame exceeds radio MTU"))?;
        self.file.write_all(&encoded)?;
        self.file.flush()?;
        Ok(encoded.len())
    }

    pub fn poll_frames(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let mut raw = [0u8; 512];
        match self.file.read(&mut raw) {
            Ok(0) => Ok(Vec::new()),
            Ok(n) => Ok(self.deframer.feed(&raw[..n])),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kiss_escaping_roundtrip() {
        let payload = vec![0x01, KISS_FEND, 0x42, KISS_FESC, KISS_TFEND, KISS_TFESC, 0xFF];
        let encoded = kiss_encode(&payload, LORA_MAX_MTU).expect("encode");
        assert_eq!(encoded[0], KISS_FEND);
        assert_eq!(*encoded.last().unwrap(), KISS_FEND);

        let mut deframer = KissDeframer::new();
        let mut noisy = vec![0x99, 0x88];
        noisy.extend_from_slice(&encoded);
        let mut out = Vec::new();
        for chunk in noisy.chunks(3) {
            out.extend(deframer.feed(chunk));
        }
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], payload);
    }

    #[test]
    fn test_lora_mtu_rejection() {
        let oversized = vec![0xAB; LORA_MAX_MTU + 1];
        assert!(kiss_encode(&oversized, LORA_MAX_MTU).is_none());
    }
}
