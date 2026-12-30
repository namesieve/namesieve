//! The TLS rule of all connections: TLS 1.3 and a post-quantum key exchange.
//! Only list downloads also accept a classical key exchange.

use namesieve_core::config::{Config, Peer};
use std::path::Path;
use std::sync::Arc;
use tokio_rustls::rustls::client::Resumption;
use tokio_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use tokio_rustls::rustls::crypto::aws_lc_rs::kx_group;
use tokio_rustls::rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls13_signature,
};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use tokio_rustls::rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use tokio_rustls::rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, RootCertStore,
    ServerConfig, SignatureScheme, version,
};
use ureq::tls::{TlsConfig as HttpTls, TlsConfigBuilder};

/// The algorithms of each connection, as a server and as a client.
fn provider() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    // Without a TLS 1.2 suite, no connection can use TLS 1.2.
    provider.cipher_suites.retain(|suite| suite.tls13().is_some());
    // Each is a hybrid of ML-KEM and a classical exchange.
    provider.kx_groups =
        vec![kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768, kx_group::SECP384R1MLKEM1024];
    provider
}

/// The setup of list downloads. Some list hosts have no post-quantum exchange, and a list is
/// public data. The hybrid groups stay first.
pub fn list_http() -> TlsConfigBuilder {
    let mut provider = provider();
    provider.kx_groups.extend([kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]);
    HttpTls::builder().unversioned_rustls_crypto_provider(Arc::new(provider))
}

/// The setup of a connection to an upstream server. It trusts the public CAs.
pub fn upstream() -> Result<ClientConfig, String> {
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    Ok(ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|e| format!("error: TLS setup failed: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// The setup of an HTTP client. It trusts the public CAs if the caller adds no other.
pub fn http() -> TlsConfigBuilder {
    HttpTls::builder().unversioned_rustls_crypto_provider(Arc::new(provider()))
}

/// The TLS setup of a config, or `None` without TLS listeners.
pub fn load(config: &Config, config_path: &Path) -> Result<Option<Arc<ServerConfig>>, String> {
    let Some(tls) = config.tls() else { return Ok(None) };
    let directory = config_path.parent().unwrap_or(Path::new(""));
    let key = directory.join(&tls.key);
    let (chain, private) = (certificates(&directory.join(&tls.certificate))?, private_key(&key)?);
    let mut server = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|e| format!("error: cannot set up TLS: {e}"))?
        .with_no_client_auth()
        .with_single_cert(chain, private)
        .map_err(|e| failed(&key, &e))?;
    server.alpn_protocols = vec![b"dot".to_vec()];
    Ok(Some(Arc::new(server)))
}

fn failed(path: &Path, error: &dyn std::fmt::Display) -> String {
    format!("error: {}: {error}", path.display())
}

/// The certificates of a PEM file.
fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let chain = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| failed(path, &e))?;
    if chain.is_empty() { Err(failed(path, &"no certificate")) } else { Ok(chain) }
}

fn private_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_file(path).map_err(|e| failed(path, &e))
}

/// The version of the peer protocol. A different version stops the handshake.
const PEER_PROTOCOL: &[u8] = b"namesieve-peer/1";

/// The two sides of the connection to the peer. Each side shows its certificate.
pub fn peer(peer: &Peer, config_path: &Path) -> Result<(Arc<ServerConfig>, Arc<ClientConfig>), String> {
    let directory = config_path.parent().unwrap_or(Path::new(""));
    let key = directory.join(&peer.key);
    let chain = certificates(&directory.join(&peer.certificate))?;
    let theirs = certificates(&directory.join(&peer.peer_certificate))?;
    let provider = Arc::new(provider());
    let pinned = Arc::new(Pinned {
        certificate: theirs[0].clone(),
        algorithms: provider.signature_verification_algorithms,
    });
    let versions = |e: Error| format!("error: cannot set up TLS: {e}");

    let mut server = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&version::TLS13])
        .map_err(versions)?
        .with_client_cert_verifier(Arc::clone(&pinned) as Arc<dyn ClientCertVerifier>)
        .with_single_cert(chain.clone(), private_key(&key)?)
        .map_err(|e| failed(&key, &e))?;
    server.alpn_protocols = vec![PEER_PROTOCOL.to_vec()];
    // Each connection must show the certificate again.
    server.send_tls13_tickets = 0;

    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])
        .map_err(versions)?
        .dangerous()
        .with_custom_certificate_verifier(pinned)
        .with_client_auth_cert(chain, private_key(&key)?)
        .map_err(|e| failed(&key, &e))?;
    client.alpn_protocols = vec![PEER_PROTOCOL.to_vec()];
    client.resumption = Resumption::disabled();
    Ok((Arc::new(server), Arc::new(client)))
}

/// Accept one certificate only, byte for byte.
///
/// A CA would also accept its other certificates. The end time has no effect: the owner replaces the
/// file to end the trust, and an old certificate must not stop the sync.
#[derive(Debug)]
struct Pinned {
    certificate: CertificateDer<'static>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl Pinned {
    fn check(&self, given: &CertificateDer<'_>) -> Result<(), Error> {
        if *given == self.certificate {
            Ok(())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    /// The other side must have the key of the certificate.
    fn signature(
        &self,
        message: &[u8],
        given: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, given, signed, &self.algorithms)
    }
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        given: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(given).map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is off".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        given: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, given, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

impl ClientCertVerifier for Pinned {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        given: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(given).map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is off".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        given: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, given, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
