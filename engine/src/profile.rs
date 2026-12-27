use super::*;
use rustls::{
    client::Resumption,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::{CertifiedKey, SingleCertAndKey},
    RootCertStore,
};
use std::sync::Mutex;
use std::time::Instant;

const MAX_PROFILES: usize = 32;
const MAX_CHAIN: usize = 262144;
const MAX_KEY: usize = 65536;
const BAD_PROFILE: i32 = -9;
const BAD_KEY: i32 = -10;

type Cache = Option<(Instant, Arc<ClientConfig>)>;
pub(super) struct Profile {
    host: String,
    port: u16,
    offers: Vec<u8>,
    lifetime: Duration,
    roots: Option<Arc<RootCertStore>>,
    client: Option<Arc<CertifiedKey>>,
    // Configurations are never shared between profiles. Rotating the generation
    // also disconnects any late ticket issued to an already-running connection.
    cache: Mutex<(u64, Cache)>,
}
struct Registry {
    last: i64,
    slots: Vec<(i64, Arc<Profile>)>,
}
static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    last: 0,
    slots: Vec::new(),
});

fn certificates(mut bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    if bytes.len() > MAX_CHAIN {
        return Err(BAD_PROFILE);
    }
    let mut list = Vec::new();
    while !bytes.is_empty() {
        if list.len() >= 16 || bytes.len() < 4 {
            return Err(BAD_PROFILE);
        }
        let n = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        bytes = &bytes[4..];
        if n == 0 || n > bytes.len() {
            return Err(BAD_PROFILE);
        }
        list.push(CertificateDer::from(bytes[..n].to_vec()));
        bytes = &bytes[n..];
    }
    Ok(list)
}

impl Profile {
    fn new(
        host: String,
        port: u16,
        offers: Vec<u8>,
        ttl: u32,
        trust: &[u8],
        chain: &[u8],
        key: &[u8],
    ) -> Result<Self> {
        if port == 0
            || ttl > 3600
            || key.len() > MAX_KEY
            || offers.len() > 4095
            || ServerName::try_from(host.as_str()).is_err()
        {
            return Err(BAD_PROFILE);
        }
        let roots = if trust.is_empty() {
            None
        } else {
            let mut store = RootCertStore::empty();
            for ca in certificates(trust)? {
                store.add(ca).map_err(|_| TRUST)?;
            }
            Some(Arc::new(store))
        };
        let client = if key.is_empty() && chain.is_empty() {
            None
        } else {
            let certs = certificates(chain)?;
            if certs.is_empty() || key.is_empty() {
                return Err(BAD_KEY);
            }
            // Parse the caller's borrowed PKCS#8 synchronously. No queued closure
            // or profile retains the original bytevector or a DER key copy.
            let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
            let signer =
                rustls::crypto::ring::sign::any_supported_type(&der).map_err(|_| BAD_KEY)?;
            let ck = CertifiedKey::new(certs, signer);
            ck.keys_match().map_err(|_| BAD_KEY)?;
            Some(Arc::new(ck))
        };
        Ok(Self {
            host,
            port,
            offers,
            lifetime: Duration::from_secs(ttl.into()),
            roots,
            client,
            cache: Mutex::new((0, None)),
        })
    }
    pub(super) fn system(&self) -> bool {
        self.roots.is_none()
    }
    fn build(&self) -> Result<ClientConfig> {
        let mut cfg = if let Some(store) = &self.roots {
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .map_err(tls_error)?
                .with_root_certificates(store.clone())
                .with_no_client_auth()
        } else {
            platform()?
        };
        if let Some(key) = &self.client {
            cfg.client_auth_cert_resolver = Arc::new(SingleCertAndKey::from(key.clone()));
        }
        cfg.resumption = if self.lifetime.is_zero() {
            Resumption::disabled()
        } else {
            Resumption::in_memory_sessions(8)
        };
        Ok(cfg)
    }
    // Never hold a mutex across a call to a platform trust manager.
    pub(super) fn config(&self, host: &str, port: u16, offers: &[u8]) -> Result<ClientConfig> {
        if self.host != host || self.port != port || self.offers != offers {
            return Err(BAD_PROFILE);
        }
        if self.lifetime.is_zero() {
            return self.build();
        }
        let epoch = {
            let mut state = self.cache.lock().unwrap();
            if let Some((start, cfg)) = &state.1 {
                if start.elapsed() < self.lifetime {
                    return Ok((**cfg).clone());
                }
                state.1 = None;
            }
            state.0
        };
        let cfg = Arc::new(self.build()?);
        let mut state = self.cache.lock().unwrap();
        if state.0 != epoch {
            return Err(BAD_PROFILE);
        }
        let (_, chosen) = state.1.get_or_insert_with(|| (Instant::now(), cfg));
        Ok((**chosen).clone())
    }
    fn forget(&self) {
        let mut state = self.cache.lock().unwrap();
        state.0 = state.0.wrapping_add(1);
        state.1 = None;
    }
}
fn register(value: Profile) -> Result<i64> {
    let mut table = REGISTRY.lock().unwrap();
    if table.slots.len() >= MAX_PROFILES {
        return Err(BUSY);
    }
    let id = table.last.checked_add(1).ok_or(BUSY)?;
    table.last = id;
    table.slots.push((id, Arc::new(value)));
    Ok(id)
}
pub(super) fn find(id: i64) -> Result<Arc<Profile>> {
    REGISTRY
        .lock()
        .unwrap()
        .slots
        .iter()
        .find(|p| p.0 == id)
        .map(|p| p.1.clone())
        .ok_or(BAD_PROFILE)
}
#[no_mangle]
pub unsafe extern "C" fn moi_tls_profile(
    host: *const c_char,
    port: u16,
    offers: *const c_char,
    ttl: u32,
    roots: *const u8,
    rn: usize,
    chain: *const u8,
    cn: usize,
    key: *const u8,
    kn: usize,
) -> i64 {
    let input = |p: *const u8, n: usize| {
        if n == 0 {
            &[][..]
        } else {
            std::slice::from_raw_parts(p, n)
        }
    };
    let Ok((name, protocols)) = endpoint(host, offers) else {
        return BAD_PROFILE as i64;
    };
    Profile::new(
        name,
        port,
        protocols,
        ttl,
        input(roots, rn),
        input(chain, cn),
        input(key, kn),
    )
    .and_then(register)
    .unwrap_or_else(i64::from)
}
#[no_mangle]
pub extern "C" fn moi_tls_manage(id: i64, action: i32) -> i32 {
    let mut table = REGISTRY.lock().unwrap();
    if id == 0 && action == 3 {
        table.slots.clear();
        return 1;
    }
    let Some(i) = table.slots.iter().position(|p| p.0 == id) else {
        return 0;
    };
    match action {
        0 => {}
        1 => table.slots[i].1.forget(),
        2 => {
            table.slots.swap_remove(i);
        }
        _ => return 0,
    }
    1
}
pub(super) fn inspect(conn: &ClientConnection, buf: &mut [u8]) -> Result<usize> {
    let chain = conn.peer_certificates().ok_or(TRUST)?;
    let len: usize = chain.iter().map(|cert| 4 + cert.len()).sum();
    if len == 0 || len > MAX_CHAIN {
        return Err(PROTOCOL);
    }
    if buf.is_empty() {
        return Ok(len);
    }
    if buf.len() < len {
        return Err(PROTOCOL);
    }
    let mut pos = 0;
    for cert in chain {
        buf[pos..pos + 4].copy_from_slice(&(cert.len() as u32).to_be_bytes());
        pos += 4;
        buf[pos..pos + cert.len()].copy_from_slice(cert);
        pos += cert.len();
    }
    Ok(pos)
}

#[cfg(test)]
#[path = "sessions.rs"]
mod sessions;
