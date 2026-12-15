//! Production TLS: formal ALPN, certificate pinning, replaceable
//! issuance configuration.
//!
//! Status (2026-12-15): the formal CA is **decided** — a self-built
//! private CA (offline root -> intermediate -> leaf, see
//! [`crate::ca`] and `docs/PRODUCTION-TRUST.md`). The ceremony has
//! not been run yet, so this module still ships the *interfaces
//! and enforcement*, not credentials:
//!
//! - ALPN is the frozen production value [`PRODUCTION_ALPN`]
//!   (`qfcore/1`, QFCORE-ADR-018); the experiment value
//!   `qfcore-test-v1` is retired and negotiated nowhere.
//! - Trust is certificate pinning: the client accepts only a leaf
//!   whose SHA-256 fingerprint matches a configured
//!   [`CertificatePin`], on top of normal chain validation against
//!   caller-supplied roots. No roots are bundled and no CA is faked:
//!   after the ceremony the root is supplied through
//!   [`ProductionTlsConfig`] without code changes.
//! - Issuance goes through [`CertificateIssuer`]: [`crate::ca::CaIssuer`]
//!   is the production path (online intermediate); until the
//!   ceremony provisions it, [`UnprovisionedIssuer`] fails closed
//!   with [`TransportError::CaNotProvisioned`]; [`StaticIssuer`]
//!   serves operator-supplied DER material (the replaceable
//!   configuration path the binaries already use via
//!   `--cert-der`/`--key-der`).
//! - The no-test-keys gate is unchanged: binaries refuse to run
//!   without either explicit dev-mode test keys or real material;
//!   nothing here mints a production-looking certificate.
//!
//! 0-RTT stays disabled on both sides (R-0), same as [`crate::tls`].

use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

use crate::error::TransportError as Error;
use crate::tls::transport_config;

/// Frozen production ALPN (QFCORE-ADR-018, PROTOCOL-v1 §0.1).
/// Negotiated by every config this crate builds, test or production;
/// the experiment token `qfcore-test-v1` is retired.
pub const PRODUCTION_ALPN: &[u8] = b"qfcore/1";

/// SHA-256 fingerprint pin for one leaf certificate (DER bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CertificatePin([u8; 32]);

impl CertificatePin {
    /// Pin a certificate by its DER encoding.
    pub fn from_cert_der(cert_der: &[u8]) -> Self {
        let digest = Sha256::digest(cert_der);
        let mut pin = [0u8; 32];
        pin.copy_from_slice(&digest);
        Self(pin)
    }

    /// Parse a 64-character lowercase/uppercase hex pin (config form).
    pub fn from_hex(text: &str) -> Result<Self, Error> {
        let bytes = text.as_bytes();
        if bytes.len() != 64 {
            return Err(Error::InvalidValue("certificate pin must be 64 hex chars"));
        }
        let mut pin = [0u8; 32];
        for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_value(pair[0])?;
            let lo = hex_value(pair[1])?;
            pin[i] = (hi << 4) | lo;
        }
        Ok(Self(pin))
    }

    /// True when `cert_der` is exactly the pinned certificate.
    pub fn matches(&self, cert_der: &[u8]) -> bool {
        // Constant-time compare: pins are not secret, but the habit
        // costs nothing and avoids a timing side channel on config.
        let candidate = Self::from_cert_der(cert_der).0;
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(candidate.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    /// Lowercase hex form for configuration files and logs.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            out.push(char::from_digit(u32::from(byte >> 4), 16).expect("nibble"));
            out.push(char::from_digit(u32::from(byte & 0x0f), 16).expect("nibble"));
        }
        out
    }
}

impl std::fmt::Debug for CertificatePin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CertificatePin({})", self.to_hex())
    }
}

fn hex_value(byte: u8) -> Result<u8, Error> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(Error::InvalidValue("certificate pin is not hex")),
    }
}

/// Certificate material handed out by a [`CertificateIssuer`].
pub struct IssuedCertificate {
    /// Leaf first, then intermediates (DER).
    pub chain_der: Vec<Vec<u8>>,
    /// Private key for the leaf (PKCS#8 / SEC1 / PKCS#1 DER).
    pub key_der: Vec<u8>,
}

/// Where production certificates come from. Implementations are
/// configuration, not code paths baked into the transport: swapping
/// the eventual CA in means supplying a new issuer, nothing else.
pub trait CertificateIssuer: Send + Sync {
    /// Issue (or load) the certificate for `server_name`.
    fn issue(&self, server_name: &str) -> Result<IssuedCertificate, Error>;
}

/// The current reality: no formal CA has been provisioned. Fails
/// closed — it never mints a self-signed stand-in that could be
/// mistaken for a production credential.
pub struct UnprovisionedIssuer;

impl CertificateIssuer for UnprovisionedIssuer {
    fn issue(&self, _server_name: &str) -> Result<IssuedCertificate, Error> {
        Err(Error::CaNotProvisioned)
    }
}

/// Operator-supplied static material (files loaded by the binary,
/// e.g. `--cert-der`/`--key-der`). This is the replaceable
/// configuration path until a CA issuer exists.
pub struct StaticIssuer {
    chain_der: Vec<Vec<u8>>,
    key_der: Vec<u8>,
}

impl StaticIssuer {
    pub fn new(chain_der: Vec<Vec<u8>>, key_der: Vec<u8>) -> Result<Self, Error> {
        if chain_der.is_empty() || chain_der.iter().any(Vec::is_empty) {
            return Err(Error::InvalidValue("certificate chain must not be empty"));
        }
        if key_der.is_empty() {
            return Err(Error::InvalidValue("private key must not be empty"));
        }
        // Validate the key parses now, not at first handshake.
        PrivateKeyDer::try_from(key_der.clone())
            .map_err(|_| Error::InvalidValue("key DER is not a recognised DER key"))?;
        Ok(Self { chain_der, key_der })
    }
}

impl CertificateIssuer for StaticIssuer {
    fn issue(&self, _server_name: &str) -> Result<IssuedCertificate, Error> {
        Ok(IssuedCertificate {
            chain_der: self.chain_der.clone(),
            key_der: self.key_der.clone(),
        })
    }
}

/// Replaceable production TLS configuration.
///
/// `roots_der` are the trust anchors for chain validation — empty
/// until the product side settles on a CA, in which case pinning
/// alone decides (the pinned leaf itself is the anchor). `pins`
/// must be non-empty for a client: an unpinned production client
/// would trust any chain the roots accept, which is not the
/// contract. Server side ignores `pins`/`roots_der`.
#[derive(Clone, Default)]
pub struct ProductionTlsConfig {
    pub server_name: String,
    pub pins: Vec<CertificatePin>,
    pub roots_der: Vec<Vec<u8>>,
}

/// Production TLS identity + trust policy, built from an issuer and
/// configuration. Builds rustls/quinn configs with
/// [`PRODUCTION_ALPN`] and 0-RTT disabled.
pub struct ProductionTls {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    config: ProductionTlsConfig,
}

impl ProductionTls {
    /// Load identity material through `issuer` for the configured
    /// server name. Fails closed when no CA is provisioned.
    pub fn from_issuer(
        issuer: &dyn CertificateIssuer,
        config: ProductionTlsConfig,
    ) -> Result<Self, Error> {
        if config.server_name.is_empty() {
            return Err(Error::InvalidValue("server name must not be empty"));
        }
        let issued = issuer.issue(&config.server_name)?;
        Self::from_issued(issued, config)
    }

    fn from_issued(issued: IssuedCertificate, config: ProductionTlsConfig) -> Result<Self, Error> {
        if issued.chain_der.is_empty() {
            return Err(Error::InvalidValue("certificate chain must not be empty"));
        }
        let chain: Vec<CertificateDer<'static>> = issued
            .chain_der
            .into_iter()
            .map(CertificateDer::from)
            .collect();
        let key = PrivateKeyDer::try_from(issued.key_der)
            .map_err(|_| Error::InvalidValue("key DER is not a recognised DER key"))?;
        Ok(Self { chain, key, config })
    }

    /// Pin of the leaf this identity presents (for publishing to
    /// clients through configuration).
    pub fn leaf_pin(&self) -> CertificatePin {
        CertificatePin::from_cert_der(self.chain[0].as_ref())
    }

    /// rustls server config: production ALPN, 0-RTT off.
    pub fn rustls_server_config(&self) -> Result<rustls::ServerConfig, Error> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(Error::Tls)?
            .with_no_client_auth()
            .with_single_cert(self.chain.clone(), self.key.clone_key())?;
        config.max_early_data_size = 0; // R-0.
        config.alpn_protocols = vec![PRODUCTION_ALPN.to_vec()];
        Ok(config)
    }

    /// rustls client config: chain validation against configured
    /// roots (or the pinned leaves when no CA roots exist yet)
    /// **and** a mandatory leaf pin match. Production ALPN, 0-RTT
    /// off. Empty `pins` is a configuration error, never a silent
    /// fall-back to unpinned trust.
    pub fn rustls_client_config(&self) -> Result<rustls::ClientConfig, Error> {
        if self.config.pins.is_empty() {
            return Err(Error::InvalidValue(
                "production client requires at least one certificate pin",
            ));
        }
        let mut roots = rustls::RootCertStore::empty();
        if self.config.roots_der.is_empty() {
            // No CA yet: the presented leaf is its own anchor, and
            // the pin check below is what actually decides trust.
            roots.add(self.chain[0].clone()).map_err(Error::Tls)?;
        } else {
            for root in &self.config.roots_der {
                roots
                    .add(CertificateDer::from(root.clone()))
                    .map_err(Error::Tls)?;
            }
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .map_err(|_| Error::InvalidValue("root store cannot build a verifier"))?;
        let verifier = Arc::new(PinnedVerifier {
            inner,
            pins: self.config.pins.clone(),
        });
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(Error::Tls)?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        config.enable_early_data = false; // R-0.
        config.alpn_protocols = vec![PRODUCTION_ALPN.to_vec()];
        Ok(config)
    }

    /// quinn server config derived from [`Self::rustls_server_config`].
    pub fn server_config(
        &self,
        idle_timeout: Option<Duration>,
    ) -> Result<quinn::ServerConfig, Error> {
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(
            self.rustls_server_config()?,
        ))
        .map_err(|_| Error::InvalidValue("rustls server config lacks a QUIC cipher suite"))?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        config.transport_config(transport_config(idle_timeout)?);
        Ok(config)
    }

    /// quinn client config derived from [`Self::rustls_client_config`].
    pub fn client_config(
        &self,
        idle_timeout: Option<Duration>,
    ) -> Result<quinn::ClientConfig, Error> {
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(
            self.rustls_client_config()?,
        ))
        .map_err(|_| Error::InvalidValue("rustls client config lacks a QUIC cipher suite"))?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(transport_config(idle_timeout)?);
        Ok(config)
    }
}

/// Delegating verifier: normal WebPKI chain validation **plus** a
/// mandatory leaf pin. Either failing rejects the handshake.
#[derive(Debug)]
struct PinnedVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    pins: Vec<CertificatePin>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !self.pins.iter().any(|pin| pin.matches(end_entity.as_ref())) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestTls;

    fn static_tls() -> (ProductionTls, CertificatePin) {
        let test = TestTls::generate().expect("material");
        let (cert, key) = test.to_parts();
        let pin = CertificatePin::from_cert_der(&cert);
        let issuer = StaticIssuer::new(vec![cert], key).expect("static issuer");
        let tls = ProductionTls::from_issuer(
            &issuer,
            ProductionTlsConfig {
                server_name: "localhost".to_owned(),
                pins: vec![pin],
                roots_der: Vec::new(),
            },
        )
        .expect("production tls from static material");
        (tls, pin)
    }

    #[test]
    fn production_alpn_is_frozen_value() {
        assert_eq!(PRODUCTION_ALPN, b"qfcore/1");
        let (tls, _) = static_tls();
        assert_eq!(
            tls.rustls_server_config().expect("server").alpn_protocols,
            vec![PRODUCTION_ALPN.to_vec()]
        );
        assert_eq!(
            tls.rustls_client_config().expect("client").alpn_protocols,
            vec![PRODUCTION_ALPN.to_vec()]
        );
    }

    #[test]
    fn pin_hex_round_trip_and_match() {
        let (tls, pin) = static_tls();
        assert_eq!(tls.leaf_pin(), pin);
        let parsed = CertificatePin::from_hex(&pin.to_hex()).expect("hex pin");
        assert_eq!(parsed, pin);
        assert!(CertificatePin::from_hex("abcd").is_err());
        assert!(CertificatePin::from_hex(&"z".repeat(64)).is_err());
        let other = TestTls::generate().expect("other");
        let (other_cert, _) = other.to_parts();
        assert!(!pin.matches(&other_cert));
    }

    #[test]
    fn unprovisioned_issuer_fails_closed() {
        let result = ProductionTls::from_issuer(
            &UnprovisionedIssuer,
            ProductionTlsConfig {
                server_name: "example.invalid".to_owned(),
                pins: Vec::new(),
                roots_der: Vec::new(),
            },
        );
        assert!(matches!(result, Err(Error::CaNotProvisioned)));
    }

    #[test]
    fn client_without_pin_is_refused() {
        let test = TestTls::generate().expect("material");
        let (cert, key) = test.to_parts();
        let issuer = StaticIssuer::new(vec![cert], key).expect("issuer");
        let tls = ProductionTls::from_issuer(
            &issuer,
            ProductionTlsConfig {
                server_name: "localhost".to_owned(),
                pins: Vec::new(),
                roots_der: Vec::new(),
            },
        )
        .expect("identity loads");
        assert!(tls.rustls_client_config().is_err());
    }

    #[test]
    fn zero_rtt_stays_disabled() {
        let (tls, _) = static_tls();
        assert_eq!(
            tls.rustls_server_config()
                .expect("server")
                .max_early_data_size,
            0
        );
        assert!(
            !tls.rustls_client_config()
                .expect("client")
                .enable_early_data
        );
    }
}
