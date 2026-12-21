use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use rustls::crypto::ring::sign::any_supported_type;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::TransportError;
use crate::tls::LocalCa;

const MAX_CACHED_CERTS: usize = 256;

pub struct SniCertResolver {
    ca: Arc<LocalCa>,
    fallback_host: String,
    cache: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl SniCertResolver {
    pub fn new(ca: Arc<LocalCa>, fallback_host: impl Into<String>) -> Self {
        Self {
            ca,
            fallback_host: fallback_host.into(),
            cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn ca(&self) -> &LocalCa {
        &self.ca
    }

    pub fn resolve_host(&self, host: &str) -> Result<Arc<CertifiedKey>, TransportError> {
        let key = host.to_ascii_lowercase();
        if let Ok(guard) = self.cache.read()
            && let Some(hit) = guard.get(&key)
        {
            return Ok(Arc::clone(hit));
        }

        let (chain, key_der) = self.ca.issue_leaf(&key)?;
        let signing_key = any_supported_type(&key_der)
            .map_err(|e| TransportError::Tls(format!("signing key: {e}")))?;
        let certified = Arc::new(CertifiedKey::new(chain, signing_key));

        if let Ok(mut guard) = self.cache.write() {
            if guard.len() >= MAX_CACHED_CERTS {
                guard.clear();
            }
            guard.insert(key, Arc::clone(&certified));
        }
        Ok(certified)
    }
}

impl fmt::Debug for SniCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SniCertResolver")
            .field("fallback_host", &self.fallback_host)
            .finish()
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = client_hello
            .server_name()
            .filter(|name| !name.is_empty())
            .unwrap_or(&self.fallback_host);
        self.resolve_host(host).ok()
    }
}
