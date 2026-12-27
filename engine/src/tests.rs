use super::*;
use rustls::{
    pki_types::PrivatePkcs8KeyDer, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use std::net::TcpListener;
use std::time::Instant;

fn test_connection(
    host: &str,
    trusted: bool,
    version: &'static rustls::SupportedProtocolVersion,
    offer: &[u8],
    clean: bool,
) -> Result<Duration> {
    let identity = rcgen::generate_simple_self_signed(vec!["fixture.test".to_owned()]).unwrap();
    let cert = identity.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key.into())
        .unwrap();
    server.alpn_protocols = if offer == b"missing" {
        vec![]
    } else {
        vec![b"echo/1".to_vec()]
    };
    let mut roots = RootCertStore::empty();
    if trusted {
        roots.add(cert).unwrap()
    }
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    socket.set_nonblocking(true).unwrap();
    let peer = std::thread::spawn(move || {
        let (io, _) = listener.accept().unwrap();
        io.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut stream = StreamOwned::new(ServerConnection::new(Arc::new(server)).unwrap(), io);
        let mut ping = [0; 4];
        if stream.read_exact(&mut ping).is_err() {
            return false;
        }
        assert_eq!(&ping, b"ping");
        assert_eq!(stream.conn.server_name(), Some("fixture.test"));
        stream.write_all(b"pong").unwrap();
        if clean {
            stream.conn.send_close_notify();
        }
        stream.flush().unwrap();
        true
    });
    let started = Instant::now();
    let result = handshake(socket, config, host, offer, &AtomicBool::new(false));
    let elapsed = started.elapsed();
    let mut client = match result {
        Ok(c) => c,
        Err(e) => {
            assert!(!peer.join().unwrap());
            return Err(e);
        }
    };
    assert_eq!(client.conn.protocol_version(), Some(version.version));
    assert_eq!(client.conn.alpn_protocol(), Some(&b"echo/1"[..]));
    assert_eq!(client.write(b"ping"), Ok(4));
    client.flush().unwrap();
    assert!(peer.join().unwrap());
    let mut data = [0; 2];
    let mut answer = Vec::new();
    for _ in 0..100 {
        match client.read(&mut data) {
            Ok(0) => {
                assert!(clean);
                break;
            }
            Ok(n) => answer.extend_from_slice(&data[..n]),
            Err(READ | WRITE) => std::thread::sleep(Duration::from_millis(1)),
            Err(TRUNCATED) => {
                assert!(!clean);
                break;
            }
            Err(e) => panic!("read failed {e}"),
        }
    }
    assert_eq!(answer, b"pong");
    assert_eq!(
        client.read(&mut data),
        if clean { Ok(0) } else { Err(TRUNCATED) }
    );
    Ok(elapsed)
}

#[test]
fn rejects_missing_trust_name_and_alpn() {
    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        assert_eq!(
            test_connection("fixture.test", false, version, b"echo/1", true),
            Err(TRUST)
        );
        assert_eq!(
            test_connection("wrong.test", true, version, b"echo/1", true),
            Err(TRUST)
        );
        assert_eq!(
            test_connection("fixture.test", true, version, b"missing", true),
            Err(ALPN)
        );
        assert_eq!(
            test_connection("fixture.test", true, version, b"other", true),
            Err(ALPN)
        );
    }
}

#[test]
fn encrypted_exchange_and_full_handshake_benchmark() {
    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        test_connection("fixture.test", true, version, b"echo/1", false).unwrap();
        let mut times = [0; 5];
        for t in &mut times {
            *t = test_connection("fixture.test", true, version, b"other\0echo/1", true)
                .unwrap()
                .as_micros();
        }
        times.sort();
        println!(
            "NETWORK {:?} full-handshake-us {:?} median {}",
            version.version, times, times[2]
        );
    }
}

#[test]
fn stalled_peer_and_cancellation() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    socket.set_nonblocking(true).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let cancel = stop.clone();
    let thread = std::thread::spawn(move || {
        let cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
        handshake(socket, cfg, "fixture.test", &[], &cancel).err()
    });
    let mut header = [0; 5];
    peer.read_exact(&mut header).unwrap();
    assert_eq!(header[0], 22);
    stop.store(true, Ordering::Release);
    assert_eq!(thread.join().unwrap(), Some(SOCKET));
}
