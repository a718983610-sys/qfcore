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
//! - CA-anchored clients also require CRLs
//!   ([`ProductionTlsConfig::crls_der`]). Revocation is enforced by
//!   the rustls WebPKI verifier used for the handshake: full chain
//!   below the trust anchor, unknown status denied, expired CRLs
//!   denied. A stapled OCSP response is not a decision — rustls
//!   0.23 does not validate it — so this path does not treat OCSP
//!   as a pass or a skip. Pin-only clients (no CA root yet) have
//!   no CRL issuer and do not claim a revocation check.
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
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime,
};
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
/// contract. Server side ignores `pins`/`roots_der`/`crls_der`.
///
/// `crls_der` are DER certificate revocation lists. A client with
/// CA roots must supply at least one; the handshake verifier
/// checks the whole chain below the trust anchor and fails closed
/// on unknown status or an expired CRL. CRLs are not fetched
/// during the handshake — publish them with the roots and pins.
/// Pin-only clients (empty `roots_der`) must not set `crls_der`:
/// there is no CRL issuer on that path.
#[derive(Clone, Default)]
pub struct ProductionTlsConfig {
    pub server_name: String,
    pub pins: Vec<CertificatePin>,
    pub roots_der: Vec<Vec<u8>>,
    /// DER-encoded CRLs. Required when [`Self::roots_der`] is
    /// non-empty; forbidden when it is empty.
    pub crls_der: Vec<Vec<u8>>,
    /// Offline OCSP responses (RFC 6960, [`crate::ocsp`]). Optional.
    /// When non-empty, a CA-anchored client requires an in-window
    /// `good` response for the leaf (signed by the intermediate) and
    /// for that intermediate (signed by a configured root). A
    /// `revoked` or `unknown` status fails closed. Forbidden when
    /// [`Self::roots_der`] is empty. Not fetched during the handshake.
    pub ocsp_der: Vec<Vec<u8>>,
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
    /// roots (or the pinned leaves when no CA roots exist yet),
    /// CRL revocation when the client is CA-anchored, **and** a
    /// mandatory leaf pin match. Production ALPN, 0-RTT off.
    /// Empty `pins` is a configuration error, never a silent
    /// fall-back to unpinned trust. Empty CRLs on a CA-anchored
    /// client are a configuration error, never a silent skip of
    /// revocation.
    pub fn rustls_client_config(&self) -> Result<rustls::ClientConfig, Error> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = self.certificate_verifier(provider.clone())?;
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

    /// Check one presented server certificate with the same
    /// verifier [`Self::rustls_client_config`] installs into the
    /// handshake. `intermediate_ders` is the chain after the leaf
    /// (the intermediate, not the trust anchor). `now_unix` is the
    /// verification time, explicit so tests do not depend on the
    /// wall clock.
    ///
    /// The handshake OCSP staple is not an input: rustls 0.23 records
    /// a staple and does not validate it. When [`ProductionTlsConfig::ocsp_der`]
    /// is non-empty, revocation uses those configured responses
    /// ([`crate::ocsp`]) in addition to the CRLs. An empty OCSP set
    /// does not mean OCSP passed.
    pub fn verify_server_certificate(
        &self,
        end_entity_der: &[u8],
        intermediate_ders: &[&[u8]],
        server_name: &str,
        now_unix: i64,
    ) -> Result<(), Error> {
        if now_unix < 0 {
            return Err(Error::InvalidValue(
                "verification time is before the Unix epoch",
            ));
        }
        let server_name = ServerName::try_from(server_name)
            .map_err(|_| Error::InvalidValue("server name is not a valid DNS name or IP"))?;
        let intermediates: Vec<CertificateDer<'static>> = intermediate_ders
            .iter()
            .map(|der| CertificateDer::from(der.to_vec()))
            .collect();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = self.certificate_verifier(provider)?;
        verifier
            .verify_server_cert(
                &CertificateDer::from(end_entity_der.to_vec()),
                &intermediates,
                &server_name,
                &[],
                UnixTime::since_unix_epoch(std::time::Duration::from_secs(now_unix as u64)),
            )
            .map(|_| ())
            .map_err(Error::Tls)
    }

    /// Verifier shared by the handshake config and
    /// [`Self::verify_server_certificate`].
    ///
    /// CA-anchored clients use rustls's defaults for CRL scope:
    /// every certificate below the trust anchor, and unknown
    /// revocation status is an error. `allow_unknown_revocation_status`
    /// and `only_check_end_entity_revocation` are deliberately not
    /// called. CRL expiration is enforced (rustls's own default is
    /// to ignore `nextUpdate`).
    fn certificate_verifier(
        &self,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<Arc<dyn ServerCertVerifier>, Error> {
        if self.config.pins.is_empty() {
            return Err(Error::InvalidValue(
                "production client requires at least one certificate pin",
            ));
        }
        let ca_anchored = !self.config.roots_der.is_empty();
        if ca_anchored && self.config.crls_der.is_empty() {
            return Err(Error::InvalidValue(
                "production client with CA roots requires at least one CRL",
            ));
        }
        if !ca_anchored && !self.config.crls_der.is_empty() {
            return Err(Error::InvalidValue(
                "CRLs require CA roots; pin-only clients have no CRL issuer",
            ));
        }
        if !ca_anchored && !self.config.ocsp_der.is_empty() {
            return Err(Error::InvalidValue(
                "OCSP responses require CA roots; pin-only clients have no OCSP issuer",
            ));
        }
        for response in &self.config.ocsp_der {
            if response.is_empty() || response.len() > crate::ocsp::OCSP_RESPONSE_MAX_BYTES {
                return Err(Error::InvalidValue(
                    "OCSP response is empty or exceeds the size cap",
                ));
            }
        }
        let mut roots = rustls::RootCertStore::empty();
        if !ca_anchored {
            // No CA yet: the presented leaf is its own anchor, and
            // the pin check below is what actually decides trust.
            // There is no issuer CRL on this path.
            roots.add(self.chain[0].clone()).map_err(Error::Tls)?;
        } else {
            for root in &self.config.roots_der {
                roots
                    .add(CertificateDer::from(root.clone()))
                    .map_err(Error::Tls)?;
            }
        }
        let mut builder =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider);
        if ca_anchored {
            let crls = self
                .config
                .crls_der
                .iter()
                .cloned()
                .map(CertificateRevocationListDer::from);
            builder = builder.with_crls(crls).enforce_revocation_expiration();
        }
        let inner = builder.build().map_err(|_| {
            Error::InvalidValue("roots or CRLs cannot build a certificate verifier")
        })?;
        Ok(Arc::new(PinnedVerifier {
            inner,
            pins: self.config.pins.clone(),
            ocsp_der: self.config.ocsp_der.clone(),
            roots_der: self.config.roots_der.clone(),
        }))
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

/// Delegating verifier: WebPKI chain validation (and CRL
/// revocation, when the inner verifier was built with CRLs)
/// **plus** a mandatory leaf pin. When `ocsp_der` is non-empty, the
/// leaf and its intermediate also need an in-window OCSP `good`
/// response. The pin does not override CRL or OCSP revocation.
#[derive(Debug)]
struct PinnedVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    pins: Vec<CertificatePin>,
    ocsp_der: Vec<Vec<u8>>,
    roots_der: Vec<Vec<u8>>,
}

fn check_ocsp(
    responses: &[Vec<u8>],
    roots_der: &[Vec<u8>],
    end_entity: &[u8],
    intermediates: &[CertificateDer<'_>],
    now_unix: i64,
) -> Result<(), Error> {
    let Some(intermediate) = intermediates.first() else {
        return Err(Error::InvalidValue(
            "OCSP requires the issuing intermediate in the presented chain",
        ));
    };
    crate::ocsp::require_good_ocsp(responses, &[intermediate.as_ref()], end_entity, now_unix)?;
    let roots: Vec<&[u8]> = roots_der.iter().map(Vec::as_slice).collect();
    crate::ocsp::require_good_ocsp(responses, &roots, intermediate.as_ref(), now_unix)
}

fn ocsp_to_rustls(error: Error) -> rustls::Error {
    let text = error.to_string();
    let kind = if text.contains("revoked") {
        rustls::CertificateError::Revoked
    } else if text.contains("window") || text.contains("expired") {
        rustls::CertificateError::Expired
    } else {
        rustls::CertificateError::Other(rustls::OtherError(std::sync::Arc::new(
            std::io::Error::new(std::io::ErrorKind::InvalidData, text),
        )))
    };
    rustls::Error::InvalidCertificate(kind)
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
            .verify_server_cert(end_entity, intermediates, server_name, &[], now)?;
        // The staple argument is intentionally discarded. rustls does
        // not validate it; configured responses are the OCSP decision.
        let _ = ocsp_response;
        if self.ocsp_der.is_empty() {
            return Ok(ServerCertVerified::assertion());
        }
        let now_unix = i64::try_from(now.as_secs())
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::Expired))?;
        if let Err(error) = check_ocsp(
            &self.ocsp_der,
            &self.roots_der,
            end_entity.as_ref(),
            intermediates,
            now_unix,
        ) {
            return Err(ocsp_to_rustls(error));
        }
        Ok(ServerCertVerified::assertion())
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
                crls_der: Vec::new(),
                ocsp_der: Vec::new(),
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
                crls_der: Vec::new(),
                ocsp_der: Vec::new(),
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
                crls_der: Vec::new(),
                ocsp_der: Vec::new(),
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
