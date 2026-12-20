//! A private certificate authority for one simulated topology.

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{crypto::CryptoProvider, ClientConfig, RootCertStore, ServerConfig};
use std::sync::{Arc, OnceLock};

#[derive(Debug, Default)]
pub(crate) struct LabTls(OnceLock<Result<Authority, String>>);

#[derive(Debug)]
struct Authority {
    issuer: CertifiedIssuer<'static, KeyPair>,
    client: Arc<ClientConfig>,
}

impl LabTls {
    fn authority(&self) -> Result<&Authority, String> {
        self.0
            .get_or_init(|| Authority::new().map_err(|e| e.to_string()))
            .as_ref()
            .map_err(Clone::clone)
    }

    pub(crate) fn client_config(&self) -> Result<Arc<ClientConfig>, String> {
        Ok(self.authority()?.client.clone())
    }

    pub(crate) fn ca_pem(&self) -> Result<String, String> {
        Ok(self.authority()?.issuer.pem())
    }

    pub(crate) fn server_config(&self, names: Vec<String>) -> Result<Arc<ServerConfig>, String> {
        let authority = self.authority()?;
        let mut params = CertificateParams::new(names).map_err(|e| e.to_string())?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let key = KeyPair::generate().map_err(|e| e.to_string())?;
        let cert = params
            .signed_by(&key, &authority.issuer)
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
        Ok(Arc::new(config))
    }
}

// Keep the ring backend for the simulator's Windows and cross-compiled builds.
#[allow(deprecated)]
fn tls_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl Authority {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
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
        Ok(Self {
            issuer,
            client: Arc::new(client),
        })
    }
}
