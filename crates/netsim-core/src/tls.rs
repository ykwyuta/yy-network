//! A private certificate authority for one simulated topology.

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{crypto::CryptoProvider, ClientConfig, RootCertStore, ServerConfig};
use std::sync::{Arc, OnceLock};

#[derive(Debug, Default)]
pub(crate) struct LabTls {
    authority: OnceLock<Result<Authority, String>>,
    inspector: OnceLock<Result<CertifiedIssuer<'static, KeyPair>, String>>,
    corporate: OnceLock<Result<Arc<ClientConfig>, String>>,
    careless: OnceLock<Result<Arc<ClientConfig>, String>>,
    /// The secrets of every connection, for the packet analyser.
    pub(crate) keys: Arc<crate::analyze::KeyStore>,
}

#[derive(Debug)]
struct Authority {
    issuer: CertifiedIssuer<'static, KeyPair>,
    client: Arc<ClientConfig>,
}

impl LabTls {
    fn authority(&self) -> Result<&Authority, String> {
        self.authority
            .get_or_init(|| Authority::new(self.keys.clone()).map_err(|e| e.to_string()))
            .as_ref()
            .map_err(Clone::clone)
    }

    pub(crate) fn client_config(&self) -> Result<Arc<ClientConfig>, String> {
        Ok(self.authority()?.client.clone())
    }

    /// For a device that may also trust the gateway of the company.
    pub(crate) fn client_config_for(&self, corporate: bool, insecure: bool) -> Result<Arc<ClientConfig>, String> {
        if !corporate && !insecure {
            return self.client_config();
        }
        let slot = if insecure { &self.careless } else { &self.corporate };
        slot.get_or_init(|| {
            let mut c = (*self.client_config()?).clone();
            if insecure {
                c.dangerous().set_certificate_verifier(Arc::new(TrustAnybody));
                return Ok(Arc::new(c));
            }
            let make = || -> Result<_, Box<dyn std::error::Error>> {
                let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
                roots.add(self.authority()?.issuer.der().clone())?;
                roots.add(self.inspector()?.der().clone())?;
                Ok(rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), tls_provider()).build()?)
            };
            let v = make().map_err(|e| e.to_string())?;
            c.dangerous().set_certificate_verifier(v);
            Ok(Arc::new(c))
        }).clone()
    }

    /// The authority of gateways that open TLS. Nobody trusts it unless told.
    fn inspector(&self) -> Result<&CertifiedIssuer<'static, KeyPair>, String> {
        self.inspector.get_or_init(|| {
            let make = || -> Result<_, rcgen::Error> {
                let mut p = CertificateParams::default();
                p.distinguished_name.push(DnType::CommonName, "yy-network corporate inspection CA");
                p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
                p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
                CertifiedIssuer::self_signed(p, KeyPair::generate()?)
            };
            make().map_err(|e| e.to_string())
        }).as_ref().map_err(Clone::clone)
    }

    pub(crate) fn inspector_pem(&self) -> Result<String, String> {
        Ok(self.inspector()?.pem())
    }

    pub(crate) fn inspection_config(&self, name: &str) -> Result<Arc<ServerConfig>, String> {
        self.config_from(vec![name.to_string()], self.inspector()?)
    }

    pub(crate) fn ca_pem(&self) -> Result<String, String> {
        Ok(self.authority()?.issuer.pem())
    }

    pub(crate) fn server_config(&self, names: Vec<String>) -> Result<Arc<ServerConfig>, String> {
        self.config_from(names, &self.authority()?.issuer)
    }

    fn config_from(&self, names: Vec<String>, issuer: &CertifiedIssuer<'static, KeyPair>) -> Result<Arc<ServerConfig>, String> {
        let mut params = CertificateParams::new(names).map_err(|e| e.to_string())?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let key = KeyPair::generate().map_err(|e| e.to_string())?;
        let cert = params
            .signed_by(&key, issuer)
            .map_err(|e| e.to_string())?;
        let mut config = ServerConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .map_err(|e| e.to_string())?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.key_log = self.keys.clone();
        Ok(Arc::new(config))
    }
}

/// The name in certificates of RADIUS servers.
const RADIUS_NAME: &str = "radius.yy-network.internal";

/// Certificates for 802.1X (TLS 1.2, as EAP-TLS and PEAP define it).
impl LabTls {
    /// `trusted`: signed by the lab's authority, not by itself.
    pub(crate) fn eap_server(&self, trusted: bool, ask_client: bool) -> Result<Arc<ServerConfig>, String> {
        let make = || -> Result<_, Box<dyn std::error::Error>> {
            let ca = self.authority()?;
            let mut params = CertificateParams::new(vec![RADIUS_NAME.to_string()])?;
            params.distinguished_name.push(DnType::CommonName, RADIUS_NAME);
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            let key = KeyPair::generate()?;
            let cert = if trusted { params.signed_by(&key, &ca.issuer)? } else { params.self_signed(&key)? };
            let b = ServerConfig::builder_with_provider(tls_provider()).with_protocol_versions(&[&rustls::version::TLS12])?;
            let b = if ask_client {
                let mut roots = RootCertStore::empty();
                roots.add(ca.issuer.der().clone())?;
                b.with_client_cert_verifier(rustls::server::WebPkiClientVerifier::builder_with_provider(roots.into(), tls_provider()).build()?)
            } else {
                b.with_no_client_auth()
            };
            Ok(b.with_single_cert(vec![cert.der().clone()], PrivatePkcs8KeyDer::from(key.serialize_der()).into())?)
        };
        make().map(Arc::new).map_err(|e| e.to_string())
    }

    /// `identity`: present a certificate for this user. `verify`: check the
    /// server's.
    pub(crate) fn eap_client(&self, identity: Option<&str>, verify: bool) -> Result<rustls::ClientConnection, String> {
        let make = || -> Result<_, Box<dyn std::error::Error>> {
            let ca = self.authority()?;
            let b = ClientConfig::builder_with_provider(tls_provider()).with_protocol_versions(&[&rustls::version::TLS12])?;
            let b = if verify {
                let mut roots = RootCertStore::empty();
                roots.add(ca.issuer.der().clone())?;
                b.with_root_certificates(roots)
            } else {
                b.dangerous().with_custom_certificate_verifier(Arc::new(TrustAnybody))
            };
            let config = match identity {
                Some(user) => {
                    let mut params = CertificateParams::default();
                    params.distinguished_name = rcgen::DistinguishedName::new();
                    params.distinguished_name.push(DnType::CommonName, user);
                    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
                    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
                    let key = KeyPair::generate()?;
                    let cert = params.signed_by(&key, &ca.issuer)?;
                    b.with_client_auth_cert(vec![cert.der().clone()], PrivatePkcs8KeyDer::from(key.serialize_der()).into())?
                }
                None => b.with_no_client_auth(),
            };
            Ok(rustls::ClientConnection::new(Arc::new(config), RADIUS_NAME.try_into()?)?)
        };
        make().map_err(|e| e.to_string())
    }
}

/// A station told not to check the server's certificate.
#[derive(Debug)]
struct TrustAnybody;

impl rustls::client::danger::ServerCertVerifier for TrustAnybody {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &rustls::pki_types::ServerName<'_>, _: &[u8], _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &tls_provider().signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &tls_provider().signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        tls_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// The user a certificate was made for: its subject's common name.
pub(crate) fn common_name(cert: &[u8]) -> Option<String> {
    // (the issuer has one as well, and comes first)
    let at = cert.windows(5).rposition(|w| w == [6, 3, 0x55, 4, 3])? + 5;
    let n = *cert.get(at + 1)? as usize;
    String::from_utf8(cert.get(at + 2..at + 2 + n)?.to_vec()).ok()
}

// Keep the ring backend for the simulator's Windows and cross-compiled builds.
#[allow(deprecated)]
fn tls_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl Authority {
    fn new(keys: Arc<crate::analyze::KeyStore>) -> Result<Self, Box<dyn std::error::Error>> {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "yy-network simulation CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate()?)?;
        let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        roots.add(issuer.der().clone())?;
        let mut client = ClientConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        client.key_log = keys;
        Ok(Self {
            issuer,
            client: Arc::new(client),
        })
    }
}
