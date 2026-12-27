//! Private transport ABI. The worker keeps the original descriptor for readiness
//! waits. The verifier owns a duplicate until handoff, even on cancellation.
use rustls::{pki_types::ServerName, ClientConfig, ClientConnection, ProtocolVersion};
use std::ffi::{c_char, CStr};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    mpsc, Arc,
};
use std::time::Duration;

#[cfg(target_os = "android")]
mod android;
mod profile;
#[cfg(test)]
mod tests;

const READ: i32 = -1;
const WRITE: i32 = -2;
const TRUST: i32 = -3;
const PROTOCOL: i32 = -4;
const TRUNCATED: i32 = -5;
const SOCKET: i32 = -6;
const BUSY: i32 = -7;
const ALPN: i32 = -8;
type Result<T> = std::result::Result<T, i32>;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

struct Secure {
    conn: ClientConnection,
    socket: TcpStream,
}
enum State {
    Pending(mpsc::Receiver<Result<Box<Secure>>>),
    Ready(Box<Secure>),
}
pub struct Session {
    stop: Arc<AtomicBool>,
    state: State,
}

#[cfg(not(target_os = "android"))]
fn platform() -> Result<ClientConfig> {
    use rustls_platform_verifier::BuilderVerifierExt;
    Ok(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(tls_error)?
            .with_platform_verifier()
            .map_err(|_| TRUST)?
            .with_no_client_auth(),
    )
}
#[cfg(target_os = "android")]
fn platform() -> Result<ClientConfig> {
    Ok(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(tls_error)?
            .dangerous()
            .with_custom_certificate_verifier(android::platform_verifier()?)
            .with_no_client_auth(),
    )
}

fn io_error(e: io::Error, direction: i32) -> i32 {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => direction,
        io::ErrorKind::UnexpectedEof => TRUNCATED,
        io::ErrorKind::InvalidData => PROTOCOL,
        _ => SOCKET,
    }
}

fn tls_error(e: rustls::Error) -> i32 {
    use rustls::{AlertDescription, Error};
    match e {
        Error::InvalidCertificate(_) | Error::NoCertificatesPresented => TRUST,
        Error::NoApplicationProtocol
        | Error::AlertReceived(AlertDescription::NoApplicationProtocol) => ALPN,
        _ => PROTOCOL,
    }
}

impl Secure {
    fn flush(&mut self) -> Result<()> {
        while self.conn.wants_write() {
            if self
                .conn
                .write_tls(&mut self.socket)
                .map_err(|e| io_error(e, WRITE))?
                == 0
            {
                return Err(SOCKET);
            }
        }
        Ok(())
    }
    fn receive(&mut self) -> Result<()> {
        let n = self
            .conn
            .read_tls(&mut self.socket)
            .map_err(|e| io_error(e, READ))?;
        let state = self.conn.process_new_packets().map_err(tls_error)?;
        if n == 0 && !state.peer_has_closed() {
            return Err(TRUNCATED);
        }
        Ok(())
    }
    fn read(&mut self, data: &mut [u8]) -> Result<usize> {
        // At most one network read per turn, even for empty or control records.
        match self.conn.reader().read(data) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            other => return other.map_err(|e| io_error(e, READ)),
        }
        self.flush()?;
        self.receive()?;
        self.flush()?;
        self.conn.reader().read(data).map_err(|e| io_error(e, READ))
    }
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        self.flush()?;
        let n = self
            .conn
            .writer()
            .write(data)
            .map_err(|e| io_error(e, WRITE))?;
        if n == 0 {
            return Err(SOCKET);
        }
        Ok(n)
    }
}

fn handshake(
    socket: TcpStream,
    mut config: ClientConfig,
    host: &str,
    protocols: &[u8],
    stop: &AtomicBool,
) -> Result<Box<Secure>> {
    let identity = ServerName::try_from(host.to_owned()).map_err(|_| TRUST)?;
    if !protocols.is_empty() {
        config.alpn_protocols = protocols.split(|&v| v == 0).map(|p| p.to_vec()).collect();
    }

    let mut conn = ClientConnection::new(Arc::new(config), identity).map_err(tls_error)?;
    conn.set_buffer_limit(Some(65536));
    let mut client = Box::new(Secure { conn, socket });
    loop {
        if stop.load(Ordering::Acquire) {
            return Err(SOCKET);
        }
        let progress = client.flush().and_then(|_| {
            if client.conn.is_handshaking() {
                client.receive().map(|_| false)
            } else {
                Ok(true)
            }
        });
        match progress {
            Ok(true) => break,
            Ok(false) => {}
            Err(READ | WRITE) => std::thread::park_timeout(Duration::from_millis(2)),
            Err(code) => return Err(code),
        }
    }
    if !protocols.is_empty()
        && !client
            .conn
            .alpn_protocol()
            .is_some_and(|p| protocols.split(|&v| v == 0).any(|s| s == p))
    {
        return Err(ALPN);
    }
    Ok(client)
}

#[cfg(windows)]
unsafe fn duplicate(fd: isize) -> io::Result<TcpStream> {
    use std::os::windows::io::BorrowedSocket;
    let original = BorrowedSocket::borrow_raw(fd as _);
    original.try_clone_to_owned().map(TcpStream::from)
}
#[cfg(unix)]
unsafe fn duplicate(fd: isize) -> io::Result<TcpStream> {
    use std::os::fd::BorrowedFd;
    let original = BorrowedFd::borrow_raw(fd as _);
    original.try_clone_to_owned().map(TcpStream::from)
}

struct Permit;
impl Drop for Permit {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}
fn start(socket: TcpStream, host: String, protocols: Vec<u8>, id: i64) -> Result<Box<Session>> {
    // Limit slow OS trust calls, including ones whose caller already timed out.
    if ACTIVE.fetch_add(1, Ordering::AcqRel) >= 4 {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
        return Err(BUSY);
    }
    let permit = Permit;
    let stop = Arc::new(AtomicBool::new(false));
    let cancelled = stop.clone();
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("moi-tls".into())
        .spawn(move || {
            let mut system = true;
            let config = if id == 0 {
                platform().map(|mut cfg| {
                    cfg.resumption = rustls::client::Resumption::disabled();
                    cfg
                })
            } else {
                profile::find(id).and_then(|profile| {
                    system = profile.system();
                    let port = socket.peer_addr().map_err(|_| SOCKET)?.port();
                    profile.config(&host, port, &protocols)
                })
            };
            let result = config
                .and_then(|cfg| handshake(socket, cfg, &host, &protocols, &cancelled))
                .and_then(|s| {
                    #[cfg(target_os = "android")]
                    if system && s.conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed) {
                        android::check(s.conn.peer_certificates().ok_or(TRUST)?, &host)?;
                    }
                    #[cfg(not(target_os = "android"))]
                    let _ = system;
                    Ok(s)
                });
            drop(permit);
            let _ = tx.send(result);
        })
        .map_err(|_| BUSY)?;
    Ok(Box::new(Session {
        stop,
        state: State::Pending(rx),
    }))
}

unsafe fn endpoint(host: *const c_char, offers: *const c_char) -> Result<(String, Vec<u8>)> {
    let name = CStr::from_ptr(host).to_str().map_err(|_| TRUST)?;
    let mut protocols = CStr::from_ptr(offers).to_bytes().to_vec();
    for byte in &mut protocols {
        if *byte == b'\n' {
            *byte = 0;
        }
    }
    Ok((name.trim_end_matches('.').into(), protocols))
}

// All pointers are supplied by the private plugin shim on the owning worker.
// No buffers from Scheme are retained past a call.
#[no_mangle]
pub unsafe extern "C" fn moi_tls_start(
    fd: isize,
    host: *const c_char,
    offers: *const c_char,
    id: i64,
) -> *mut Session {
    let Ok(socket) = duplicate(fd) else {
        return std::ptr::null_mut();
    };
    let Ok((name, protocols)) = endpoint(host, offers) else {
        return std::ptr::null_mut();
    };
    start(socket, name, protocols, id)
        .map(Box::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn moi_tls_poll(s: &mut Session, ms: i32) -> i32 {
    if let State::Pending(rx) = &s.state {
        match rx.recv_timeout(Duration::from_millis(ms as u64)) {
            Ok(Ok(stream)) => s.state = State::Ready(stream),
            Ok(Err(code)) => return code,
            Err(mpsc::RecvTimeoutError::Timeout) => return 0,
            Err(_) => return PROTOCOL,
        }
    }
    1
}

#[no_mangle]
pub unsafe extern "C" fn moi_tls_io(s: &mut Session, op: i32, data: *mut u8, n: i32) -> i32 {
    let State::Ready(stream) = &mut s.state else {
        return PROTOCOL;
    };
    let result = match op {
        0 => stream.read(std::slice::from_raw_parts_mut(data, n as usize)),
        1 => stream.write(std::slice::from_raw_parts(data, n as usize)),
        2 => stream.flush().map(|_| 0),
        3 => {
            return match stream.conn.protocol_version() {
                Some(ProtocolVersion::TLSv1_3) => 13,
                Some(ProtocolVersion::TLSv1_2) => 12,
                _ => PROTOCOL,
            }
        }
        4 => {
            let value = stream.conn.alpn_protocol().unwrap_or_default();
            if value.len() > n as usize {
                return PROTOCOL;
            }
            std::ptr::copy_nonoverlapping(value.as_ptr(), data, value.len());
            Ok(value.len())
        }
        5 => Ok(usize::from(
            stream.conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed),
        )),
        6 => profile::inspect(
            &stream.conn,
            std::slice::from_raw_parts_mut(data, n as usize),
        ),
        _ => return PROTOCOL,
    };
    result.map(|n| n as i32).unwrap_or_else(|e| e)
}

#[no_mangle]
pub unsafe extern "C" fn moi_tls_free(ptr: *mut Session) {
    let mut s = Box::from_raw(ptr);
    s.stop.store(true, Ordering::Release);
    if let State::Ready(stream) = &mut s.state {
        stream.conn.send_close_notify();
        let _ = stream.flush(); // one best-effort nonblocking shutdown
    }
}
