use super::*;

use rustls::{
    pki_types::PrivatePkcs8KeyDer, server::WebPkiClientVerifier, HandshakeKind, RootCertStore,
    ServerConfig, ServerConnection, StreamOwned,
};
use std::net::TcpListener;
use std::time::Instant;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

// Gross allocation traffic on the handshake thread only. No instrumentation
// in the distributed cdylib and no global counters shared by parallel tests.
struct Counting;
thread_local! {static ALLOCATED:Cell<usize>=const{Cell::new(0)};}
#[global_allocator]
static ALLOCATOR: Counting = Counting;
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCATED.with(|c| c.set(c.get().wrapping_add(l.size())));
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCATED.with(|c| c.set(c.get().wrapping_add(n)));
        System.realloc(p, l, n)
    }
}

fn one(cert: &[u8]) -> Vec<u8> {
    let mut list = (cert.len() as u32).to_be_bytes().to_vec();
    list.extend_from_slice(cert);
    list
}
struct Fixture {
    root: Vec<u8>,
    client: Vec<u8>,
    key: Vec<u8>,
    server: Arc<ServerConfig>,
    leaf: Vec<u8>,
}
impl Fixture {
    fn new(version: &'static rustls::SupportedProtocolVersion) -> Self {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        };
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let ca = params.self_signed(&key).unwrap();
        let authority = Issuer::new(params, key);
        let issue = |name: &str, usage| {
            let mut p = CertificateParams::new(vec![name.to_owned()]).unwrap();
            p.distinguished_name.push(rcgen::DnType::CommonName, name);
            p.extended_key_usages = vec![usage];
            let k = KeyPair::generate().unwrap();
            (
                p.signed_by(&k, &authority).unwrap().der().clone(),
                k.serialize_der(),
            )
        };
        let (leaf, sk) = issue("fixture.test", ExtendedKeyUsagePurpose::ServerAuth);
        let (client, ck) = issue("client.test", ExtendedKeyUsagePurpose::ClientAuth);
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![leaf.clone(), ca.der().clone()],
                PrivatePkcs8KeyDer::from(sk).into(),
            )
            .unwrap();
        server.alpn_protocols = vec![b"echo/1".to_vec()];
        Self {
            root: one(ca.der()),
            client: one(&client),
            key: ck,
            server: Arc::new(server),
            leaf: one(&leaf),
        }
    }
    fn make(&self, ttl: u32) -> Profile {
        Profile::new(
            "fixture.test".into(),
            443,
            b"echo/1".to_vec(),
            ttl,
            &self.root,
            &self.client,
            &self.key,
        )
        .unwrap()
    }
    fn exchange(&self, cfg: ClientConfig) -> Result<(bool, u128, usize)> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        socket.set_nonblocking(true).unwrap();
        let server = self.server.clone();
        let expected = self.client.clone();
        let peer = std::thread::spawn(move || -> io::Result<()> {
            let (io, _) = listener.accept()?;
            io.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut stream = StreamOwned::new(ServerConnection::new(server).unwrap(), io);
            let mut ping = [0; 1];
            stream.read_exact(&mut ping)?;
            assert_eq!(one(&stream.conn.peer_certificates().unwrap()[0]), expected);
            stream.write_all(&ping)?;
            stream.conn.send_close_notify();
            stream.flush()
        });
        let start = Instant::now();
        let bytes = ALLOCATED.with(Cell::get);
        let result = handshake(
            socket,
            cfg,
            "fixture.test",
            b"echo/1",
            &AtomicBool::new(false),
        );
        let bytes = ALLOCATED.with(Cell::get).wrapping_sub(bytes);
        let time = start.elapsed().as_micros();
        let mut c = match result {
            Ok(c) => c,
            Err(e) => {
                assert!(peer.join().unwrap().is_err());
                return Err(e);
            }
        };
        let resumed = c.conn.handshake_kind() == Some(HandshakeKind::Resumed);
        let mut inspected = vec![0; inspect(&c.conn, &mut [])?];
        inspect(&c.conn, &mut inspected)?;
        assert_eq!(
            inspected,
            [self.leaf.as_slice(), self.root.as_slice()].concat()
        );
        let write = c.write(b"!").and_then(|_| c.flush());
        let accepted = peer.join().unwrap();
        write?;
        accepted.map_err(|_| PROTOCOL)?;
        let mut data = [0u8; 1];
        // Process post-handshake tickets before the next connection.
        for _ in 0..1000 {
            match c.read(&mut data) {
                Ok(1) => {
                    assert_eq!(data, *b"!");
                    return Ok((resumed, time, bytes));
                }
                Err(READ | WRITE) => std::thread::sleep(Duration::from_millis(1)),
                _ => return Err(PROTOCOL),
            }
        }
        Err(SOCKET)
    }
}

#[test]
fn rejects_bad_credentials_and_isolates_profiles() {
    let a = Fixture::new(&rustls::version::TLS13);
    let b = Fixture::new(&rustls::version::TLS13);
    let make = |roots: &[u8], chain: &[u8], key: &[u8]| {
        Profile::new(
            "fixture.test".into(),
            443,
            b"echo/1".to_vec(),
            60,
            roots,
            chain,
            key,
        )
    };
    assert!(matches!(make(&a.root, &a.client, &b.key), Err(BAD_KEY)));
    assert!(matches!(make(&a.root, &a.client, &[]), Err(BAD_KEY)));
    assert!(matches!(make(&one(b"broken"), &[], &[]), Err(TRUST)));
    assert!(certificates(&[0, 0, 1, 1]).is_err());
    let p = a.make(60);
    assert!(p.config("other.test", 443, b"echo/1").is_err());
    assert!(p.config("fixture.test", 444, b"echo/1").is_err());
    assert!(p.config("fixture.test", 443, b"h2").is_err());
    let config = |p: &Profile| p.config("fixture.test", 443, b"echo/1").unwrap();
    assert!(!a.exchange(config(&p)).unwrap().0);
    assert!(a.exchange(config(&p)).unwrap().0);
    // Even the same credentials in a fresh profile require a full handshake.
    assert!(!a.exchange(config(&a.make(60))).unwrap().0);
    for invalid in [
        make(&b.root, &a.client, &a.key),
        make(&a.root, &b.client, &b.key),
        make(&a.root, &[], &[]),
    ] {
        assert!(a.exchange(config(&invalid.unwrap())).is_err());
    }
    let id = register(p).unwrap();
    let running = find(id).unwrap();
    assert_eq!(moi_tls_manage(id, 1), 1);
    assert!(!a.exchange(config(&running)).unwrap().0);
    assert!(a.exchange(config(&running)).unwrap().0);
    // A server whose state has changed safely falls back to a full handshake.
    let mut restarted = (*a.server).clone();
    restarted.session_storage = rustls::server::ServerSessionMemoryCache::new(16);
    let a = Fixture {
        server: Arc::new(restarted),
        ..a
    };
    assert!(!a.exchange(config(&running)).unwrap().0);
    running.cache.lock().unwrap().1.as_mut().unwrap().0 -= Duration::from_secs(61);
    assert!(!a.exchange(config(&running)).unwrap().0);
    assert_eq!(moi_tls_manage(id, 2), 1);
    assert_eq!(moi_tls_manage(id, 2), 0);
    assert!(find(id).is_err());
}

#[test]
fn compare_authenticated_sessions() {
    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        let f = Fixture::new(version);
        for resume in [false, true] {
            let p = f.make(if resume { 60 } else { 0 });
            let run = || {
                f.exchange(p.config("fixture.test", 443, b"echo/1").unwrap())
                    .unwrap()
            };
            assert!(!run().0);
            let mut us = [0; 9];
            let mut bytes = [0; 9];
            for i in 0..9 {
                let (reused, t, b) = run();
                assert_eq!(reused, resume);
                us[i] = t;
                bytes[i] = b;
            }
            us.sort();
            bytes.sort();
            println!(
                "NETWORK {:?} mutual resumed={} median-us={} allocated-bytes={} samples=9",
                version.version, resume, us[4], bytes[4]
            );
        }
    }
}

#[test]
fn native_profile_borrows_inputs_and_checks_real_endpoint() {
    let mut f = Fixture::new(&rustls::version::TLS13);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let id = unsafe {
        moi_tls_profile(
            c"fixture.test".as_ptr(),
            addr.port(),
            c"echo/1".as_ptr(),
            30,
            f.root.as_ptr(),
            f.root.len(),
            f.client.as_ptr(),
            f.client.len(),
            f.key.as_ptr(),
            f.key.len(),
        )
    };
    assert!(id > 0);
    f.key.fill(0);
    f.client.fill(0);
    f.root.fill(0);
    let peer = std::thread::spawn(move || {
        let (io, _) = listener.accept().unwrap();
        io.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut stream = StreamOwned::new(ServerConnection::new(f.server).unwrap(), io);
        let mut buf = [0; 1];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(buf, [42]);
        assert!(stream.conn.peer_certificates().is_some());
    });
    let socket = TcpStream::connect(addr).unwrap();
    socket.set_nonblocking(true).unwrap();
    #[cfg(windows)]
    let fd = std::os::windows::io::AsRawSocket::as_raw_socket(&socket) as isize;
    #[cfg(unix)]
    let fd = std::os::fd::AsRawFd::as_raw_fd(&socket) as isize;
    unsafe {
        let session = moi_tls_start(fd, c"fixture.test".as_ptr(), c"echo/1".as_ptr(), id);
        assert!(!session.is_null());
        assert_eq!(moi_tls_poll(&mut *session, 5000), 1);
        assert_eq!(moi_tls_manage(id, 2), 1);
        let mut byte = 42u8;
        assert_eq!(moi_tls_io(&mut *session, 5, &mut byte, 0), 0);
        let len = moi_tls_io(&mut *session, 6, &mut byte, 0);
        assert!(len > 0);
        let mut chain = vec![0u8; len as usize];
        assert_eq!(moi_tls_io(&mut *session, 6, chain.as_mut_ptr(), len), len);
        assert!(chain.starts_with(&f.leaf));
        assert_eq!(moi_tls_io(&mut *session, 1, &mut byte, 1), 1);
        assert_eq!(moi_tls_io(&mut *session, 2, &mut byte, 0), 0);
        moi_tls_free(session);
    }
    peer.join().unwrap();
}
