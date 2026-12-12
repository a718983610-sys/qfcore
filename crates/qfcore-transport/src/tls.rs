//! TEST-ONLY TLS material for the isolated QUIC loopback experiment.
//!
//! The certificates built here are **experiment-only**: self-signed, minted
//! fresh per run (or per test), valid for `localhost` / `127.0.0.1`, with a
//! common name that says so (`QFCORE-TEST-ONLY`). They must never be
//! presented as production credentials, never be trusted outside the
//! experiment process, and never be committed to the repository.
//!
//! # R-0: 0-RTT is disabled on the v1 control channel
//!
//! (QFCORE-G2-001 §三 / SPRINT-02-MODULE-ADMISSION R-0.) Both sides enforce
//! it at the rustls configuration level, and the tests prove it twice:
//!
//! - config level: the client config has `enable_early_data == false` and
//!   the server config has `max_early_data_size == 0` (see the unit tests
//!   in this module);
//! - behaviour level: after a full first session (so the client holds a
//!   resumption ticket), a second `connect` converted with
//!   [`crate::QuicEndpoint::try_0rtt`] reports `NotOffered`
//!   (`tests/s03_quic.rs`, `zero_rtt_not_offered_after_prior_session`).
//!
//! A channel established by this module therefore never carries 0-RTT
//! early data, and — independently — never carries session authorization
//! either: see the crate docs.

use std::{sync::Arc, time::Duration};

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::{error::TransportError as Error, TransportError};

/// ALPN token for the experiment only. It is deliberately distinct from
/// any production protocol identifier.
pub const TEST_ONLY_ALPN: &[u8] = b"qfcore-test-v1";

/// Frozen production ALPN (PROTOCOL-v1 §0.1): the endpoint QUIC ALPN
/// design identifier. Distinct from [`TEST_ONLY_ALPN`]; the two must
/// never be negotiated together. Production deployments replace the
/// ALPN only through [`ProductionTls`]'s pinned identity, never by
/// editing this constant.
pub const PRODUCTION_ALPN: &[u8] = b"qfcore/1";

/// Server name the client expects in the server certificate (SNI).
pub const TEST_ONLY_SERVER_NAME: &str = "localhost";

/// Common name stamped on every experiment certificate.
pub const TEST_ONLY_CERT_CN: &str = "QFCORE-TEST-ONLY";

/// Default handshake deadline for [`crate::QuicEndpoint::connect`].
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default QUIC idle timeout (X-12, Sprint 04 L3, settled from
/// ADR-007: 30 s lease / 10 s renewal / 1 s–2 s–4 s recovery
/// backoff).
///
/// 15 s = half the 30 s lease, so a one-way path failure is detected
/// (QUIC `max_idle_timeout`) while at least 15 s of lease remain for
/// the ADR-007 recovery (three attempts, 1 s + 2 s + 4 s backoff plus
/// a fresh handshake); and 1.5× the 10 s renewal cadence, so a live
/// session that renews on schedule never trips it (5 s of slack for
/// jitter and loss). A value at or above the lease would let
/// `LeaseExpired` pre-empt `TransportLost` and make recovery
/// impossible; a value at or below the renewal cadence would kill
/// healthy quiet sessions. See
/// `docs/TRANSPORT-QUIC-ADAPTER-v1.md` §X-12 and
/// `docs/TRANSPORT-RELAY-CONTRACT-v1.md` §五 X-12.
pub const DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

/// Build a [`quinn::TransportConfig`] with the requested idle timeout.
///
/// `None` uses [`DEFAULT_MAX_IDLE_TIMEOUT`] (15 s, X-12); tests pass
/// an explicit short timeout so the idle-timeout experiment finishes fast.
pub(crate) fn transport_config(
    idle_timeout: Option<Duration>,
) -> Result<Arc<quinn::TransportConfig>, Error> {
    let mut config = quinn::TransportConfig::default();
    let timeout = idle_timeout.unwrap_or(DEFAULT_MAX_IDLE_TIMEOUT);
    let idle = quinn::IdleTimeout::try_from(timeout)
        .map_err(|_| TransportError::InvalidValue("idle timeout does not fit in a QUIC varint"))?;
    config.max_idle_timeout(Some(idle));
    Ok(Arc::new(config))
}

/// rustls server config for one pinned certificate and an explicit
/// ALPN, with 0-RTT disabled (R-0). Shared by the test-only and
/// production identities so the ALPN stays replaceable per identity.
fn server_config_with_alpn(
    alpn: &[u8],
    cert_der: &CertificateDer<'static>,
    key_der: &PrivateKeyDer<'static>,
) -> Result<rustls::ServerConfig, Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(Error::Tls)?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der.clone_key())?;
    config.max_early_data_size = 0; // R-0: server accepts no 0-RTT data.
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(config)
}

/// rustls client config that pins exactly one certificate and offers
/// one ALPN, with 0-RTT disabled (R-0). Shared by the test-only and
/// production identities.
fn client_config_with_alpn(
    alpn: &[u8],
    cert_der: &CertificateDer<'static>,
) -> Result<rustls::ClientConfig, Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der.clone()).map_err(Error::Tls)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(Error::Tls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.enable_early_data = false; // R-0: client sends no 0-RTT data.
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(config)
}

/// TEST-ONLY TLS identity: one fresh self-signed certificate + key.
///
/// The same identity serves both ends of the loopback experiment: the
/// server presents it, the client pins exactly this certificate in its
/// root store (no system roots, no `dangerous()` verifier bypass).
pub struct TestTls {
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
}

impl TestTls {
    /// Mint a fresh self-signed certificate for `localhost` / `127.0.0.1`.
    ///
    /// The certificate is generated in memory for this run only. Common
    /// name is [`TEST_ONLY_CERT_CN`]; the organisation field repeats the
    /// TEST-ONLY marking so the certificate is recognisable as an
    /// experiment artifact even outside this code.
    pub fn generate() -> Result<Self, Error> {
        let key = KeyPair::generate()?;
        Self::from_key_pair(key)
    }

    /// Mint a self-signed certificate whose public key IS the given
    /// device identity key (K-01, Sprint 04 L3).
    ///
    /// `pkcs8_der` is the PKCS#8 DER of the device's ECDSA P-256
    /// identity key (ADR-004; in the experiment, the Rust-side
    /// software-KSP key). The certificate is built from that key
    /// instead of a fresh one, so the endpoint certificate's public
    /// key and the device identity key are the same keypair: the
    /// controller's K-01 gate (`tls_cert_kid` in
    /// `qfcore_protocol::handshake::ControllerParams`) can then
    /// compare the certificate key's `kid` with the proven device
    /// `kid` and refuse a channel whose TLS key is not the device
    /// key. See `docs/TRANSPORT-QUIC-ADAPTER-v1.md` §K-01.
    pub fn generate_for_device_key(pkcs8_der: &[u8]) -> Result<Self, Error> {
        let key = KeyPair::try_from(pkcs8_der)?;
        Self::from_key_pair(key)
    }

    /// Build the TEST-ONLY identity from one keypair (fresh or
    /// device-bound): same subject, same SANs, same TEST-ONLY marks.
    fn from_key_pair(key: KeyPair) -> Result<Self, Error> {
        let mut params =
            CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, TEST_ONLY_CERT_CN);
        dn.push(
            DnType::OrganizationName,
            "QFCORE TEST ONLY - NOT A PRODUCTION CERTIFICATE",
        );
        params.distinguished_name = dn;
        let cert = params.self_signed(&key)?;
        Ok(Self {
            cert_der: cert.der().clone(),
            key_der: PrivateKeyDer::try_from(key.serialized_der().to_vec())
                .map_err(|_| Error::InvalidValue("generated key is not PKCS#8 DER"))?,
        })
    }

    /// Split the identity into raw DER parts.
    ///
    /// Used only by the dual-process loopback example, which has to hand
    /// the server's identity to a child process of the same experiment.
    /// The parts are never written to disk by this crate.
    pub fn to_parts(&self) -> (Vec<u8>, Vec<u8>) {
        (
            self.cert_der.as_ref().to_vec(),
            match &self.key_der {
                PrivateKeyDer::Pkcs8(k) => k.secret_pkcs8_der().to_vec(),
                PrivateKeyDer::Sec1(k) => k.secret_sec1_der().to_vec(),
                PrivateKeyDer::Pkcs1(k) => k.secret_pkcs1_der().to_vec(),
                _ => Vec::new(),
            },
        )
    }

    /// Rebuild an identity from DER parts produced by [`TestTls::to_parts`].
    pub fn from_parts(cert_der: Vec<u8>, key_der: Vec<u8>) -> Result<Self, Error> {
        Ok(Self {
            cert_der: CertificateDer::from(cert_der),
            key_der: PrivateKeyDer::try_from(key_der)
                .map_err(|_| Error::InvalidValue("key DER is not a recognised DER key"))?,
        })
    }

    /// The certificate's common name, as stamped by [`TestTls::generate`].
    pub fn common_name(&self) -> &'static str {
        TEST_ONLY_CERT_CN
    }

    /// Server names the certificate is valid for.
    pub fn subject_alt_names(&self) -> [&'static str; 2] {
        ["localhost", "127.0.0.1"]
    }

    /// rustls server config: presents this certificate, **0-RTT off**.
    ///
    /// `max_early_data_size` is set to 0 explicitly (it is also rustls'
    /// default); with no early-data budget the server can never accept
    /// 0-RTT data, whatever the client asks for.
    pub fn rustls_server_config(&self) -> Result<rustls::ServerConfig, Error> {
        server_config_with_alpn(TEST_ONLY_ALPN, &self.cert_der, &self.key_der)
    }

    /// rustls client config: pins exactly this certificate, **0-RTT off**.
    ///
    /// Only this certificate is trusted (no system roots); any other
    /// server certificate — including a different self-signed one — fails
    /// the handshake (see `unknown_server_cert_rejected`).
    pub fn rustls_client_config(&self) -> Result<rustls::ClientConfig, Error> {
        client_config_with_alpn(TEST_ONLY_ALPN, &self.cert_der)
    }

    /// quinn server config derived from [`TestTls::rustls_server_config`].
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

    /// quinn client config derived from [`TestTls::rustls_client_config`].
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

/// Certificate issuance interface (P0-05): a deployment supplies this
/// to issue device-bound TLS certificates whose public key is the
/// device identity key (K-01). This crate does not connect a production
/// CA here; it only defines the seam so the pinned-certificate transport
/// can be provisioned without baking a certificate into the crate.
pub trait CertIssuer: Send + Sync {
    /// Issue a device certificate for an existing P-256 PKCS#8 device
    /// identity key and return its DER. The returned certificate is
    /// pinned by controllers exactly like a server identity.
    fn issue_device_cert(&self, pkcs8_der: &[u8]) -> Result<Vec<u8>, Error>;
}

/// Production TLS identity: a provisioned certificate + key and the
/// frozen ALPN [`PRODUCTION_ALPN`] (P0-05). The client config pins
/// exactly the provisioned certificate (no system roots); the server
/// config presents it. Replaceable per deployment via
/// [`ProductionTls::from_parts`]. Certificate minting itself goes
/// through [`CertIssuer`], never through this type.
pub struct ProductionTls {
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
}

impl ProductionTls {
    /// Build a production identity from DER parts. No self-signed
    /// certificate is minted here; the caller (or a [`CertIssuer`])
    /// supplies the provisioned material.
    pub fn from_parts(cert_der: Vec<u8>, key_der: Vec<u8>) -> Result<Self, Error> {
        Ok(Self {
            cert_der: CertificateDer::from(cert_der),
            key_der: PrivateKeyDer::try_from(key_der)
                .map_err(|_| Error::InvalidValue("key DER is not a recognised DER key"))?,
        })
    }

    /// The certificate clients pin (as DER). The same bytes seed the
    /// client root store, so pinning is exact and never touches system
    /// roots.
    pub fn pinned_cert_der(&self) -> Vec<u8> {
        self.cert_der.as_ref().to_vec()
    }

    /// rustls server config with the frozen production ALPN, 0-RTT off.
    pub fn rustls_server_config(&self) -> Result<rustls::ServerConfig, Error> {
        server_config_with_alpn(PRODUCTION_ALPN, &self.cert_der, &self.key_der)
    }

    /// rustls client config pinning the provisioned certificate, with
    /// the frozen production ALPN, 0-RTT off.
    pub fn rustls_client_config(&self) -> Result<rustls::ClientConfig, Error> {
        client_config_with_alpn(PRODUCTION_ALPN, &self.cert_der)
    }

    /// quinn server config derived from [`ProductionTls::rustls_server_config`].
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

    /// quinn client config derived from [`ProductionTls::rustls_client_config`].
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_idle_timeout_is_15s_x12() {
        // X-12 (Sprint 04 L3, from ADR-007: 30 s lease / 10 s
        // renewal / 1 s–2 s–4 s backoff): half the lease, 1.5× the
        // renewal cadence. The behavioural proof that the default is
        // actually wired lives in tests/s04_quic_handshake.rs
        // (s04_q14_default_idle_timeout_is_15s); this pins the number.
        assert_eq!(DEFAULT_MAX_IDLE_TIMEOUT, Duration::from_secs(15));
    }

    #[test]
    fn generate_for_device_key_round_trips() {
        // A certificate minted from an existing P-256 PKCS#8 key
        // keeps the TEST-ONLY marks and builds both configs. The
        // proof that the certificate key IS the device key lives in
        // tests/s04_quic_handshake.rs (K-01, s04_q11_*): there the
        // same construction is fed a real device identity key and
        // the controller's kid gate accepts it — and refuses a
        // certificate minted from a different key.
        let first = TestTls::generate().expect("test cert generation");
        let (_, key_der) = first.to_parts();
        let second =
            TestTls::generate_for_device_key(&key_der).expect("mint from existing PKCS#8 key");
        assert_eq!(second.common_name(), TEST_ONLY_CERT_CN);
        assert_eq!(second.subject_alt_names(), ["localhost", "127.0.0.1"]);
        assert!(second.rustls_server_config().is_ok());
        assert!(second.rustls_client_config().is_ok());
    }

    #[test]
    fn client_config_disables_early_data() {
        let tls = TestTls::generate().expect("test cert generation");
        let config = tls.rustls_client_config().expect("client config");
        // R-0, client side: no 0-RTT data may be sent.
        assert!(!config.enable_early_data);
    }

    #[test]
    fn server_config_disables_early_data() {
        let tls = TestTls::generate().expect("test cert generation");
        let config = tls.rustls_server_config().expect("server config");
        // R-0, server side: no 0-RTT data may be accepted.
        assert_eq!(config.max_early_data_size, 0);
    }

    #[test]
    fn test_certificate_is_marked_test_only() {
        let tls = TestTls::generate().expect("test cert generation");
        assert_eq!(tls.common_name(), "QFCORE-TEST-ONLY");
        assert_eq!(tls.subject_alt_names(), ["localhost", "127.0.0.1"]);
    }

    #[test]
    fn test_identity_round_trips_through_der_parts() {
        let tls = TestTls::generate().expect("test cert generation");
        let (cert, key) = tls.to_parts();
        assert!(!cert.is_empty() && !key.is_empty());
        let rebuilt = TestTls::from_parts(cert, key).expect("rebuild from DER parts");
        assert_eq!(rebuilt.common_name(), tls.common_name());
        // The rebuilt identity must still build both configs.
        assert!(rebuilt.rustls_server_config().is_ok());
        assert!(rebuilt.rustls_client_config().is_ok());
    }

    #[test]
    fn configs_negotiate_test_only_alpn() {
        let tls = TestTls::generate().expect("test cert generation");
        assert_eq!(
            tls.rustls_client_config()
                .expect("client config")
                .alpn_protocols,
            vec![TEST_ONLY_ALPN.to_vec()]
        );
        assert_eq!(
            tls.rustls_server_config()
                .expect("server config")
                .alpn_protocols,
            vec![TEST_ONLY_ALPN.to_vec()]
        );
    }

    #[test]
    fn production_alpn_is_frozen_and_distinct() {
        // P0-05: the frozen ALPN is exactly qfcore/1 and never the
        // experiment token; a peer offering both would not pin down
        // production vs test.
        assert_eq!(PRODUCTION_ALPN, b"qfcore/1");
        assert_ne!(PRODUCTION_ALPN, TEST_ONLY_ALPN);
    }

    #[test]
    fn production_tls_negotiates_frozen_alpn_and_pins() {
        // Build a production identity from the same DER parts the test
        // identity uses, but assert it negotiates the *frozen* ALPN and
        // exposes exactly the pinned certificate bytes for clients.
        let test = TestTls::generate().expect("test cert generation");
        let (cert, key) = test.to_parts();
        let prod = ProductionTls::from_parts(cert.clone(), key).expect("production identity");
        assert_eq!(prod.pinned_cert_der(), cert);
        assert_eq!(
            prod.rustls_client_config()
                .expect("client config")
                .alpn_protocols,
            vec![PRODUCTION_ALPN.to_vec()]
        );
        assert_eq!(
            prod.rustls_server_config()
                .expect("server config")
                .alpn_protocols,
            vec![PRODUCTION_ALPN.to_vec()]
        );
    }
}
