use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, KeyPair, KeyUsagePurpose, NameConstraints,
    date_time_ymd,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use super::{keyfile, trust};
use crate::TransportError;


pub const HABBO_DOMAINS: &[&str] = &[
    "habbo.com",
    "habbo.de",
    "habbo.fr",
    "habbo.nl",
    "habbo.es",
    "habbo.com.br",
    "habbo.it",
    "habbo.fi",
    "habbo.com.tr",
    "localhost",
];

pub struct LocalCa {
    cert: Certificate,
    cert_der: CertificateDer<'static>,
    key_pair: KeyPair,
    cert_pem: String,
    key_pem: String,
    permitted_domains: Vec<String>,
}

impl LocalCa {
    pub fn default_permitted_domains(extra_domains: &[String]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for &domain in HABBO_DOMAINS {
            push_unique_domain(&mut out, domain);
        }
        for domain in extra_domains {
            push_unique_domain(&mut out, domain);
        }
        out
    }

    pub fn generate() -> Result<Self, TransportError> {
        Self::generate_constrained(&[])
    }

    pub fn generate_constrained(permitted_domains: &[String]) -> Result<Self, TransportError> {
        let today = current_unix_days();
        let (start_y, start_m, start_d) = days_to_ymd(today - 1);
        let (end_y, end_m, end_d) = days_to_ymd(today + 3650);

        let mut normalized = Vec::new();
        for domain in permitted_domains {
            push_unique_domain(&mut normalized, domain);
        }

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, trust::COMMON_NAME);
        dn.push(DnType::OrganizationName, "Sulaq");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        if !normalized.is_empty() {
            params.name_constraints = Some(NameConstraints {
                permitted_subtrees: normalized
                    .iter()
                    .map(|domain| GeneralSubtree::DnsName(domain.clone()))
                    .collect(),
                excluded_subtrees: Vec::new(),
            });
        }
        params.not_before = date_time_ymd(start_y, start_m, start_d);
        params.not_after = date_time_ymd(end_y, end_m, end_d);

        let key_pair = KeyPair::generate()
            .map_err(|error| TransportError::Tls(format!("ca keygen: {error}")))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|error| TransportError::Tls(format!("ca sign: {error}")))?;
        let cert_der = cert.der().clone();
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();
        Ok(Self {
            cert,
            cert_der,
            key_pair,
            cert_pem,
            key_pem,
            permitted_domains: normalized,
        })
    }

    pub fn load_or_create(dir: &Path) -> Result<Self, TransportError> {
        Self::load_or_create_constrained(dir, &[])
    }

    pub fn load_or_create_constrained(
        dir: &Path,
        permitted_domains: &[String],
    ) -> Result<Self, TransportError> {
        let cert_path = dir.join("sulaq-root-ca.pem");
        let key_path = dir.join("sulaq-root-ca.key");
        if cert_path.exists() && key_path.exists() {
            let cert_pem = std::fs::read_to_string(&cert_path)?;
            let raw_key = std::fs::read_to_string(&key_path)?;
            let was_plaintext = !keyfile::is_sealed(&raw_key);
            if let Some(key_pem) = keyfile::read(&raw_key)
                && let Ok(loaded) = Self::from_pem(&cert_pem, &key_pem)
            {
                let missing_domain = !loaded.permitted_domains.is_empty()
                    && permitted_domains
                        .iter()
                        .any(|domain| !loaded.permits_host(domain));
                let should_upgrade = missing_domain
                    || (loaded.permitted_domains.is_empty()
                        && !permitted_domains.is_empty()
                        && !loaded.is_user_trusted());
                if !should_upgrade {
                    if was_plaintext {
                        let _ = keyfile::write(&key_path, &key_pem);
                    }
                    return Ok(loaded);
                }
            }
        }
        std::fs::create_dir_all(dir)?;
        let fresh = Self::generate_constrained(permitted_domains)?;
        std::fs::write(&cert_path, &fresh.cert_pem)?;
        keyfile::write(&key_path, &fresh.key_pem)?;
        Ok(fresh)
    }

    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, TransportError> {
        let key_pair = KeyPair::from_pem(key_pem)
            .map_err(|error| TransportError::Tls(format!("parse ca key: {error}")))?;
        let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|error| TransportError::Tls(format!("parse ca der: {error}")))?;
        let params = CertificateParams::from_ca_cert_pem(cert_pem)
            .map_err(|error| TransportError::Tls(format!("parse ca cert: {error}")))?;
        let mut permitted_domains = Vec::new();
        if let Some(constraints) = params.name_constraints.as_ref() {
            for subtree in &constraints.permitted_subtrees {
                if let GeneralSubtree::DnsName(domain) = subtree {
                    push_unique_domain(&mut permitted_domains, domain);
                }
            }
        }
        let cert = params
            .self_signed(&key_pair)
            .map_err(|error| TransportError::Tls(format!("rebuild ca cert: {error}")))?;
        Ok(Self {
            cert,
            cert_der,
            key_pair,
            cert_pem: cert_pem.to_owned(),
            key_pem: key_pem.to_owned(),
            permitted_domains,
        })
    }

    pub fn ensure_domains(
        &self,
        dir: &Path,
        extra_domains: &[String],
    ) -> Result<Option<Self>, TransportError> {
        if self.permitted_domains.is_empty()
            || extra_domains.iter().all(|domain| self.permits_host(domain))
        {
            return Ok(None);
        }
        let mut merged = self.permitted_domains.clone();
        for domain in extra_domains {
            push_unique_domain(&mut merged, domain);
        }
        let fresh = Self::generate_constrained(&merged)?;
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join("sulaq-root-ca.pem"), &fresh.cert_pem)?;
        keyfile::write(&dir.join("sulaq-root-ca.key"), &fresh.key_pem)?;
        Ok(Some(fresh))
    }

    pub fn permitted_domains(&self) -> &[String] {
        &self.permitted_domains
    }

    pub fn permits_host(&self, host: &str) -> bool {
        if self.permitted_domains.is_empty() {
            return true;
        }
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty() {
            return false;
        }
        self.permitted_domains
            .iter()
            .any(|domain| lower == *domain || lower.ends_with(&format!(".{domain}")))
    }

    pub fn is_user_trusted(&self) -> bool {
        trust::is_trusted(self.cert_der.as_ref())
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    pub fn cert_der(&self) -> CertificateDer<'static> {
        self.cert_der.clone()
    }

    pub fn issue_leaf(
        &self,
        host: &str,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TransportError> {
        let today = current_unix_days();
        let (start_y, start_m, start_d) = days_to_ymd(today - 1);
        let (end_y, end_m, end_d) = days_to_ymd(today + 365);

        let alt_names = if host.eq_ignore_ascii_case("localhost") {
            vec![
                "localhost".to_owned(),
                "127.0.0.1".to_owned(),
                "::1".to_owned(),
            ]
        } else {
            vec![host.to_owned()]
        };
        let mut params = CertificateParams::new(alt_names)
            .map_err(|error| TransportError::Tls(format!("leaf params: {error}")))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = date_time_ymd(start_y, start_m, start_d);
        params.not_after = date_time_ymd(end_y, end_m, end_d);
        params.use_authority_key_identifier_extension = false;

        let leaf_key = KeyPair::generate()
            .map_err(|error| TransportError::Tls(format!("leaf keygen: {error}")))?;
        let leaf_cert = params
            .signed_by(&leaf_key, &self.cert, &self.key_pair)
            .map_err(|error| TransportError::Tls(format!("leaf sign: {error}")))?;

        let chain = vec![leaf_cert.der().clone(), self.cert_der.clone()];
        let key_der = PrivateKeyDer::try_from(leaf_key.serialize_der())
            .map_err(|error| TransportError::Tls(format!("leaf key der: {error}")))?;
        Ok((chain, key_der))
    }

    pub fn install_user_trust(cert_path: &Path) -> Result<(), TransportError> {
        trust::install(cert_path)
    }

    pub fn remove_user_trust() -> Result<(), TransportError> {
        trust::remove()
    }
}

fn current_unix_days() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(1_796_000_000);
    secs / 86_400
}

fn days_to_ymd(days_since_epoch: i64) -> (i32, u8, u8) {
    let shifted = days_since_epoch + 719_468;
    let era = if shifted >= 0 {
        shifted / 146_097
    } else {
        (shifted - 146_096) / 146_097
    };
    let day_of_era = (shifted - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_part + 2) / 5 + 1) as u8;
    let month = if month_part < 10 {
        (month_part + 3) as u8
    } else {
        (month_part - 9) as u8
    };
    if month <= 2 {
        year += 1;
    }
    (year as i32, month, day)
}

fn push_unique_domain(list: &mut Vec<String>, raw: &str) {
    let cleaned = raw
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cleaned.is_empty()
        || !cleaned
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
    {
        return;
    }
    if !list.iter().any(|existing| existing == &cleaned) {
        list.push(cleaned);
    }
}

#[cfg(test)]
mod tests {
    use super::LocalCa;

    #[test]
    fn constrained_ca_persists_same_certificate_across_reloads() {
        let dir = std::env::temp_dir().join(format!("sulaq-ca-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let domains = LocalCa::default_permitted_domains(&[]);
        let first = LocalCa::load_or_create_constrained(&dir, &domains).unwrap();
        let second = LocalCa::load_or_create_constrained(&dir, &domains).unwrap();
        assert_eq!(first.cert_der().as_ref(), second.cert_der().as_ref());
        assert_eq!(first.permitted_domains(), second.permitted_domains());
        let updated = second
            .ensure_domains(&dir, &["game.customhotel.test".to_owned()])
            .unwrap()
            .expect("custom domain should rotate ca");
        assert!(updated.permits_host("game.customhotel.test"));
        assert_ne!(first.cert_der().as_ref(), updated.cert_der().as_ref());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
