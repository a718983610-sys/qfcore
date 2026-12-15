//! Self-built private CA toolchain (production-trust decision,
//! 2026-12-15): offline root -> intermediate -> leaf issuance and
//! certificate-pin rotation.
//!
//! Decision (registered in `docs/PRODUCTION-TRUST.md`): QFCore
//! production TLS trusts a **self-built private CA**, not a public
//! CA. The hierarchy is deliberately shallow and offline-first:
//!
//! - **Root** (`pathLen=1`, max 10 years): generated once, its
//!   private key stays offline (operator custody, never in this
//!   repository, never on the online server). It signs exactly one
//!   kind of thing: intermediates.
//! - **Intermediate** (`pathLen=0`, max 5 years): the online
//!   issuing authority. It signs exactly one kind of thing: server
//!   leaf certificates. Compromise of the intermediate does not
//!   compromise the root; rotate the intermediate and re-issue.
//! - **Leaf** (max 397 days, `serverAuth` only): one per server
//!   name set, fresh key per issuance. Clients validate the chain
//!   against the root **and** require a [`CertificatePin`] match
//!   (see [`crate::production`]); pin rotation is [`PinSet`].
//! - **CRL**: each authority publishes a certificate revocation
//!   list ([`CaAuthority::issue_crl`]). The root CRL covers
//!   intermediates; the intermediate CRL covers leaves. CA-anchored
//!   clients require those CRLs and reject revoked certificates,
//!   unknown revocation status, and expired CRLs (see
//!   [`crate::production`]). Optional OCSP responses
//!   ([`crate::ocsp`]) are signed here and checked by the same
//!   client when configured. Handshake code does not fetch either,
//!   and does not treat a rustls OCSP staple as a decision.
//!
//! Enforcement in this module, not just convention:
//!
//! - a root cannot issue leaves and an intermediate cannot issue
//!   intermediates ([`CaKind`] is checked on every issuance, and
//!   re-derived from the certificate's basic constraints when
//!   material is loaded with [`CaAuthority::from_parts`]);
//! - validity caps are hard limits, and a child certificate never
//!   outlives its issuer;
//! - loaded material is cross-checked: the private key must match
//!   the certificate's public key, the certificate must be a CA
//!   certificate with the exact path length for its kind, and it
//!   must be valid at load time — anything else fails closed;
//! - common names carrying the TEST-ONLY mark are refused, so
//!   experiment material can never be dressed up as production CA
//!   material (and vice versa: nothing here stamps TEST-ONLY).
//!
//! Keys are ECDSA P-256 (rcgen default), serials are 128-bit OS
//! CSPRNG values. Private-key DER leaves this module only through
//! the explicit `key_der()` export for operator custody; the
//! `qfcore-ca` CLI refuses to write private keys inside a git
//! worktree by default.

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair,
    KeyUsagePurpose, PublicKeyData, RevocationReason, RevokedCertParams, SerialNumber,
};
use rustls::pki_types::CertificateDer;
use std::fmt;
use time::{Duration, OffsetDateTime};

use crate::error::TransportError as Error;
use crate::production::{CertificateIssuer, CertificatePin, IssuedCertificate};

/// Hard validity cap for the offline root: 10 years.
pub const ROOT_MAX_VALIDITY_DAYS: u32 = 3650;
/// Hard validity cap for the online intermediate: 5 years.
pub const INTERMEDIATE_MAX_VALIDITY_DAYS: u32 = 1825;
/// Hard validity cap for a server leaf: 397 days (CA/B Forum
/// server-certificate ceiling, adopted for the private CA too).
pub const LEAF_MAX_VALIDITY_DAYS: u32 = 397;
/// Default leaf validity when the operator does not choose: 90 days.
pub const LEAF_DEFAULT_VALIDITY_DAYS: u32 = 90;
/// Hard cap on a published CRL's `nextUpdate - thisUpdate` window.
///
/// Short on purpose: a CRL the client cannot refresh must not stay
/// authoritative for the life of the CA. The production verifier
/// also rejects a CRL past `nextUpdate`.
pub const CRL_MAX_VALIDITY_DAYS: u32 = 30;
/// Maximum pins held at once during a rotation overlap.
pub const PIN_SET_MAX_PINS: usize = 4;
/// Clock-skew allowance baked into `not_before`.
const NOT_BEFORE_SKEW_SECONDS: i64 = 3600;

/// One revoked serial to place on a [`CaAuthority::issue_crl`] list.
///
/// `serial` is the certificate's raw INTEGER contents (no tag or
/// length), 1..=20 bytes, not zero. Build it with
/// [`Self::from_certificate`] so the bytes match what the TLS
/// verifier compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedCertificate {
    /// Raw certificate serial.
    pub serial: Vec<u8>,
    /// Unix time the CA processed the revocation.
    pub revoked_at_unix: i64,
}

impl RevokedCertificate {
    /// Revoke the certificate in `cert_der` as of `revoked_at_unix`.
    pub fn from_certificate(cert_der: &[u8], revoked_at_unix: i64) -> Result<Self, Error> {
        if revoked_at_unix < 0 {
            return Err(Error::InvalidValue(
                "revocation time is before the Unix epoch",
            ));
        }
        let (_, parsed) = x509_parser::parse_x509_certificate(cert_der)
            .map_err(|_| Error::InvalidValue("certificate DER does not parse"))?;
        let serial = parsed.raw_serial();
        if serial.is_empty() || serial.len() > 20 || serial.iter().all(|byte| *byte == 0) {
            return Err(Error::InvalidValue(
                "certificate serial must be 1..=20 non-zero bytes",
            ));
        }
        Ok(Self {
            serial: serial.to_vec(),
            revoked_at_unix,
        })
    }
}

/// Which tier of the hierarchy an authority belongs to. The kind
/// decides what it may sign; there is no general-purpose issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaKind {
    /// Offline root: signs intermediates only.
    Root,
    /// Online intermediate: signs server leaves only.
    Intermediate,
}

impl CaKind {
    fn path_len(self) -> u8 {
        match self {
            CaKind::Root => 1,
            CaKind::Intermediate => 0,
        }
    }

    fn max_validity_days(self) -> u32 {
        match self {
            CaKind::Root => ROOT_MAX_VALIDITY_DAYS,
            CaKind::Intermediate => INTERMEDIATE_MAX_VALIDITY_DAYS,
        }
    }
}

/// One CA authority: its certificate plus signing key, with the
/// tier enforced. Construct via [`CaAuthority::generate_root`],
/// [`CaAuthority::issue_intermediate`], or
/// [`CaAuthority::from_parts`] (operator-loaded material).
pub struct CaAuthority {
    kind: CaKind,
    cert_der: Vec<u8>,
    not_after_unix: i64,
    issuer: Issuer<'static, KeyPair>,
}

impl fmt::Debug for CaAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print key material.
        f.debug_struct("CaAuthority")
            .field("kind", &self.kind)
            .field("cert_pin", &CertificatePin::from_cert_der(&self.cert_der))
            .field("not_after_unix", &self.not_after_unix)
            .finish_non_exhaustive()
    }
}

impl CaAuthority {
    /// Generate the offline root. Run this on an offline machine;
    /// export the key with [`Self::key_der`] into operator custody
    /// and keep it there. `now_unix` is explicit so issuance is
    /// testable and auditable.
    pub fn generate_root(
        common_name: &str,
        validity_days: u32,
        now_unix: i64,
    ) -> Result<Self, Error> {
        check_common_name(common_name)?;
        check_validity(validity_days, CaKind::Root.max_validity_days())?;
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let params = ca_params(common_name, CaKind::Root, validity_days, now_unix)?;
        let certified = CertifiedIssuer::self_signed(params, key)?;
        Ok(Self::from_certified(
            CaKind::Root,
            certified,
            validity_days,
            now_unix,
        ))
    }

    /// Issue the online intermediate from this root. Only a root
    /// may call this; an intermediate attempting it fails closed.
    pub fn issue_intermediate(
        &self,
        common_name: &str,
        validity_days: u32,
        now_unix: i64,
    ) -> Result<Self, Error> {
        if self.kind != CaKind::Root {
            return Err(Error::InvalidValue(
                "only the offline root may issue an intermediate",
            ));
        }
        check_common_name(common_name)?;
        check_validity(validity_days, CaKind::Intermediate.max_validity_days())?;
        check_child_within_parent(validity_days, now_unix, self.not_after_unix)?;
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let params = ca_params(common_name, CaKind::Intermediate, validity_days, now_unix)?;
        let certified = CertifiedIssuer::signed_by(params, key, &self.issuer)?;
        Ok(Self::from_certified(
            CaKind::Intermediate,
            certified,
            validity_days,
            now_unix,
        ))
    }

    /// Issue a server leaf for `server_names` (DNS names and/or IP
    /// literals). Only an intermediate may call this. The returned
    /// chain is `[leaf, intermediate]`; clients anchor at the root
    /// and pin the leaf. A fresh leaf key is generated per issuance.
    pub fn issue_leaf(
        &self,
        server_names: &[&str],
        validity_days: u32,
        now_unix: i64,
    ) -> Result<IssuedCertificate, Error> {
        if self.kind != CaKind::Intermediate {
            return Err(Error::InvalidValue(
                "only the intermediate may issue server leaves",
            ));
        }
        if server_names.is_empty() || server_names.iter().any(|name| name.trim().is_empty()) {
            return Err(Error::InvalidValue("leaf needs at least one server name"));
        }
        check_validity(validity_days, LEAF_MAX_VALIDITY_DAYS)?;
        check_child_within_parent(validity_days, now_unix, self.not_after_unix)?;
        let names: Vec<String> = server_names.iter().map(|name| (*name).to_owned()).collect();
        let mut params = CertificateParams::new(names)?;
        params.distinguished_name = distinguished_name(server_names[0]);
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(random_serial()?);
        set_validity(&mut params, validity_days, now_unix)?;
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let leaf = params.signed_by(&leaf_key, &self.issuer)?;
        Ok(IssuedCertificate {
            chain_der: vec![leaf.der().to_vec(), self.cert_der.clone()],
            key_der: leaf_key.serialized_der().to_vec(),
        })
    }

    /// Publish a CRL signed by this authority.
    ///
    /// A root CRL is authoritative for intermediates; an
    /// intermediate CRL is authoritative for leaves. `revoked` may
    /// be empty: the list still proves "not revoked" for every
    /// certificate this authority issued that is absent from it.
    /// The window is capped at [`CRL_MAX_VALIDITY_DAYS`]. Serials
    /// are the certificate's raw INTEGER contents
    /// ([`RevokedCertificate::from_certificate`]).
    pub fn issue_crl(
        &self,
        revoked: &[RevokedCertificate],
        this_update_unix: i64,
        next_update_unix: i64,
    ) -> Result<Vec<u8>, Error> {
        check_crl_window(this_update_unix, next_update_unix)?;
        let mut seen = Vec::with_capacity(revoked.len());
        let mut revoked_certs = Vec::with_capacity(revoked.len());
        for entry in revoked {
            if entry.revoked_at_unix > next_update_unix {
                return Err(Error::InvalidValue(
                    "revocation time is after the CRL next update",
                ));
            }
            if seen.iter().any(|serial: &Vec<u8>| serial == &entry.serial) {
                return Err(Error::InvalidValue(
                    "CRL lists the same certificate serial twice",
                ));
            }
            seen.push(entry.serial.clone());
            revoked_certs.push(RevokedCertParams {
                serial_number: SerialNumber::from_slice(&entry.serial),
                revocation_time: unix_time(entry.revoked_at_unix)?,
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            });
        }
        let crl = CertificateRevocationListParams {
            this_update: unix_time(this_update_unix)?,
            next_update: unix_time(next_update_unix)?,
            crl_number: random_serial()?,
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.issuer)?;
        Ok(crl.der().to_vec())
    }

    /// Load operator-held material (certificate DER + PKCS#8 key
    /// DER) and re-derive trust facts from the certificate itself:
    /// it must parse, be `CA:TRUE` with exactly the path length for
    /// `kind`, be valid at `now_unix`, and the key must match the
    /// certificate public key. Any mismatch fails closed — a leaf
    /// or a mismatched key can never be loaded as a CA.
    pub fn from_parts(
        kind: CaKind,
        cert_der: Vec<u8>,
        key_der: &[u8],
        now_unix: i64,
    ) -> Result<Self, Error> {
        let (_, parsed) = x509_parser::parse_x509_certificate(&cert_der)
            .map_err(|_| Error::InvalidValue("CA certificate DER does not parse"))?;
        let basic = parsed
            .basic_constraints()
            .map_err(|_| Error::InvalidValue("CA basic constraints are malformed"))?
            .ok_or(Error::InvalidValue("certificate has no basic constraints"))?;
        if !basic.value.ca {
            return Err(Error::InvalidValue("certificate is not a CA certificate"));
        }
        if basic.value.path_len_constraint != Some(u32::from(kind.path_len())) {
            return Err(Error::InvalidValue(
                "CA path length does not match the declared tier",
            ));
        }
        let validity = parsed.validity();
        if now_unix < validity.not_before.timestamp() || now_unix > validity.not_after.timestamp() {
            return Err(Error::InvalidValue("CA certificate is not valid now"));
        }
        let key = KeyPair::try_from(key_der)
            .map_err(|_| Error::InvalidValue("CA key DER is not a recognised PKCS#8 key"))?;
        // The key must be the certificate's key: compare SPKI DER.
        if key.subject_public_key_info() != parsed.public_key().raw {
            return Err(Error::InvalidValue(
                "CA private key does not match the certificate",
            ));
        }
        let not_after_unix = validity.not_after.timestamp();
        let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(cert_der.clone()), key)
            .map_err(|_| Error::InvalidValue("CA certificate cannot be used as an issuer"))?;
        Ok(Self {
            kind,
            cert_der,
            not_after_unix,
            issuer,
        })
    }

    fn from_certified(
        kind: CaKind,
        certified: CertifiedIssuer<'static, KeyPair>,
        validity_days: u32,
        now_unix: i64,
    ) -> Self {
        let cert_der = certified.der().to_vec();
        // CertifiedIssuer derefs to Issuer; rebuild an owned Issuer
        // from the DER so the authority is self-contained. This
        // cannot fail for material we just minted.
        let key_der = certified.key().serialized_der().to_vec();
        let key = KeyPair::try_from(key_der.as_slice()).expect("freshly minted CA key parses");
        let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(cert_der.clone()), key)
            .expect("freshly minted CA certificate is an issuer");
        Self {
            kind,
            cert_der,
            not_after_unix: now_unix + i64::from(validity_days) * 86_400,
            issuer,
        }
    }

    /// Tier of this authority.
    pub fn kind(&self) -> CaKind {
        self.kind
    }

    /// This authority's certificate DER (public; safe to publish).
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Pin of this authority's certificate.
    pub fn cert_pin(&self) -> CertificatePin {
        CertificatePin::from_cert_der(&self.cert_der)
    }

    /// Expiry (Unix seconds) of this authority's certificate.
    pub fn not_after_unix(&self) -> i64 {
        self.not_after_unix
    }

    /// Private key PKCS#8 DER for operator custody export. This is
    /// the offline-root / intermediate secret: store it outside any
    /// repository, with restrictive permissions. The CLI enforces
    /// both by default.
    pub fn key_der(&self) -> Vec<u8> {
        self.issuer.key().serialized_der().to_vec()
    }
}

/// [`CertificateIssuer`] backed by the online intermediate: the
/// production issuance path. Each `issue` mints a fresh leaf for
/// the requested server name; the root never comes online.
pub struct CaIssuer {
    intermediate: CaAuthority,
    root_der: Vec<u8>,
    leaf_validity_days: u32,
}

impl CaIssuer {
    /// Build from a loaded intermediate plus the root certificate
    /// DER (public anchor clients pin/validate against). The root
    /// certificate is parsed and must be a root-tier CA certificate;
    /// its private key is neither needed nor accepted here.
    pub fn new(
        intermediate: CaAuthority,
        root_der: Vec<u8>,
        leaf_validity_days: u32,
    ) -> Result<Self, Error> {
        if intermediate.kind() != CaKind::Intermediate {
            return Err(Error::InvalidValue(
                "online issuer must hold the intermediate, never the root",
            ));
        }
        check_validity(leaf_validity_days, LEAF_MAX_VALIDITY_DAYS)?;
        let (_, parsed) = x509_parser::parse_x509_certificate(&root_der)
            .map_err(|_| Error::InvalidValue("root certificate DER does not parse"))?;
        let basic = parsed
            .basic_constraints()
            .map_err(|_| Error::InvalidValue("root basic constraints are malformed"))?
            .ok_or(Error::InvalidValue("root has no basic constraints"))?;
        if !basic.value.ca
            || basic.value.path_len_constraint != Some(u32::from(CaKind::Root.path_len()))
        {
            return Err(Error::InvalidValue(
                "anchor certificate is not a root-tier CA certificate",
            ));
        }
        Ok(Self {
            intermediate,
            root_der,
            leaf_validity_days,
        })
    }

    /// Root certificate DER: provision into client
    /// `ProductionTlsConfig.roots_der`.
    pub fn root_der(&self) -> &[u8] {
        &self.root_der
    }

    /// Intermediate certificate DER (presented in the leaf chain).
    pub fn intermediate_der(&self) -> &[u8] {
        self.intermediate.cert_der()
    }
}

impl CertificateIssuer for CaIssuer {
    fn issue(&self, server_name: &str) -> Result<IssuedCertificate, Error> {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::InvalidValue("system clock is before the Unix epoch"))?
            .as_secs();
        let now_unix = i64::try_from(now_unix)
            .map_err(|_| Error::InvalidValue("system clock is out of range"))?;
        self.intermediate
            .issue_leaf(&[server_name], self.leaf_validity_days, now_unix)
    }
}

/// Ordered set of leaf pins with an explicit rotation overlap.
///
/// Rotation procedure (registered in `docs/PRODUCTION-TRUST.md`):
/// 1. issue the next leaf, `begin_rotation(next_pin)` and publish
///    the two-pin set to clients;
/// 2. once clients carry both pins, switch the server to the next
///    leaf — both leaves validate during the overlap;
/// 3. `complete_rotation(next_pin)` retires the old pin; publish
///    the single-pin set. The old leaf stops validating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinSet {
    pins: Vec<CertificatePin>,
}

impl PinSet {
    /// Start with the currently deployed leaf pin.
    pub fn new(current: CertificatePin) -> Self {
        Self {
            pins: vec![current],
        }
    }

    /// Build from an explicit pin list: 1..=[`PIN_SET_MAX_PINS`],
    /// no duplicates.
    pub fn from_pins(pins: Vec<CertificatePin>) -> Result<Self, Error> {
        if pins.is_empty() {
            return Err(Error::InvalidValue("pin set must not be empty"));
        }
        if pins.len() > PIN_SET_MAX_PINS {
            return Err(Error::InvalidValue("pin set exceeds the rotation cap"));
        }
        for (index, pin) in pins.iter().enumerate() {
            if pins[..index].contains(pin) {
                return Err(Error::InvalidValue("pin set contains a duplicate pin"));
            }
        }
        Ok(Self { pins })
    }

    /// Add the next leaf's pin for the overlap window. Adding a
    /// pin already present is a no-op (idempotent publishing).
    pub fn begin_rotation(&mut self, next: CertificatePin) -> Result<(), Error> {
        if self.pins.contains(&next) {
            return Ok(());
        }
        if self.pins.len() >= PIN_SET_MAX_PINS {
            return Err(Error::InvalidValue(
                "pin set is full; complete a rotation before starting another",
            ));
        }
        self.pins.push(next);
        Ok(())
    }

    /// Retire every pin except `keep`, which must already be in
    /// the set (you cannot complete a rotation to a pin clients
    /// were never given).
    pub fn complete_rotation(&mut self, keep: CertificatePin) -> Result<(), Error> {
        if !self.pins.contains(&keep) {
            return Err(Error::InvalidValue(
                "cannot complete rotation to a pin outside the set",
            ));
        }
        self.pins = vec![keep];
        Ok(())
    }

    /// Pins in publication order (current first).
    pub fn pins(&self) -> &[CertificatePin] {
        &self.pins
    }

    /// True when `cert_der` matches any pin in the set.
    pub fn matches(&self, cert_der: &[u8]) -> bool {
        self.pins.iter().any(|pin| pin.matches(cert_der))
    }

    /// Canonical text form: one lowercase hex pin per line, with a
    /// header comment. This is the file clients/operators exchange.
    pub fn render(&self) -> String {
        let mut out = String::from("# qfcore certificate pins v1 (one SHA-256 hex pin per line)\n");
        for pin in &self.pins {
            out.push_str(&pin.to_hex());
            out.push('\n');
        }
        out
    }

    /// Parse the canonical text form. Blank lines and `#` comments
    /// are ignored; anything else malformed, duplicated, empty, or
    /// over the cap is rejected.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut pins = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            pins.push(CertificatePin::from_hex(line)?);
        }
        Self::from_pins(pins)
    }
}

fn distinguished_name(common_name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    dn.push(DnType::OrganizationName, "QFRemote");
    dn
}

fn ca_params(
    common_name: &str,
    kind: CaKind,
    validity_days: u32,
    now_unix: i64,
) -> Result<CertificateParams, Error> {
    let mut params = CertificateParams::default();
    params.distinguished_name = distinguished_name(common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(kind.path_len()));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.extended_key_usages = Vec::new();
    params.use_authority_key_identifier_extension = true;
    params.serial_number = Some(random_serial()?);
    set_validity(&mut params, validity_days, now_unix)?;
    Ok(params)
}

fn set_validity(
    params: &mut CertificateParams,
    validity_days: u32,
    now_unix: i64,
) -> Result<(), Error> {
    let not_before = OffsetDateTime::from_unix_timestamp(now_unix - NOT_BEFORE_SKEW_SECONDS)
        .map_err(|_| Error::InvalidValue("issuance time is out of range"))?;
    let not_after = OffsetDateTime::from_unix_timestamp(now_unix)
        .map_err(|_| Error::InvalidValue("issuance time is out of range"))?
        + Duration::days(i64::from(validity_days));
    params.not_before = not_before;
    params.not_after = not_after;
    Ok(())
}

fn check_common_name(common_name: &str) -> Result<(), Error> {
    let trimmed = common_name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(Error::InvalidValue(
            "CA common name must be 1..=64 characters",
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(Error::InvalidValue(
            "CA common name must not contain control characters",
        ));
    }
    if trimmed.to_ascii_uppercase().contains("TEST-ONLY")
        || trimmed.to_ascii_uppercase().contains("TEST ONLY")
    {
        return Err(Error::InvalidValue(
            "production CA material must not carry the TEST-ONLY mark",
        ));
    }
    Ok(())
}

fn check_validity(validity_days: u32, cap_days: u32) -> Result<(), Error> {
    if validity_days == 0 || validity_days > cap_days {
        return Err(Error::InvalidValue(
            "certificate validity is outside the allowed range for its tier",
        ));
    }
    Ok(())
}

fn check_crl_window(this_update_unix: i64, next_update_unix: i64) -> Result<(), Error> {
    if this_update_unix < 0 || next_update_unix <= this_update_unix {
        return Err(Error::InvalidValue(
            "CRL next update must be after this update",
        ));
    }
    let span = next_update_unix - this_update_unix;
    let cap = i64::from(CRL_MAX_VALIDITY_DAYS) * 86_400;
    if span > cap {
        return Err(Error::InvalidValue(
            "CRL validity exceeds the allowed window for a published list",
        ));
    }
    Ok(())
}

fn unix_time(unix: i64) -> Result<OffsetDateTime, Error> {
    OffsetDateTime::from_unix_timestamp(unix)
        .map_err(|_| Error::InvalidValue("CRL time is out of range"))
}

fn check_child_within_parent(
    validity_days: u32,
    now_unix: i64,
    parent_not_after_unix: i64,
) -> Result<(), Error> {
    let child_not_after = now_unix
        .checked_add(i64::from(validity_days) * 86_400)
        .ok_or(Error::InvalidValue("issuance time is out of range"))?;
    if child_not_after > parent_not_after_unix {
        return Err(Error::InvalidValue(
            "child certificate would outlive its issuer",
        ));
    }
    Ok(())
}

/// 128-bit positive serial from the OS CSPRNG. Fails closed when
/// no CSPRNG is available; never a time/PID fallback.
fn random_serial() -> Result<SerialNumber, Error> {
    let mut bytes = [0u8; 16];
    fill_os_random(&mut bytes)
        .map_err(|_| Error::InvalidValue("OS CSPRNG unavailable for certificate serial"))?;
    bytes[0] &= 0x7f; // positive DER integer
    if bytes.iter().all(|byte| *byte == 0) {
        bytes[15] = 1;
    }
    Ok(SerialNumber::from_slice(&bytes))
}

/// OS CSPRNG fill (mirrors `qfcore_protocol::nonce::fill_os_random`;
/// this crate is deliberately decoupled from the protocol crate).
fn fill_os_random(bytes: &mut [u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")?.read_exact(bytes)
    }
    #[cfg(windows)]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                algorithm: *mut std::ffi::c_void,
                buffer: *mut u8,
                buffer_len: u32,
                flags: u32,
            ) -> i32;
        }
        let len = u32::try_from(bytes.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "random request too large")
        })?;
        // SAFETY: null algorithm + system-preferred flag is the
        // documented form; buffer/len describe the live slice.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(std::io::Error::other(format!(
                "BCryptGenRandom failed: NTSTATUS {status:#010x}"
            )));
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = bytes;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "no OS CSPRNG source on this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::TransportError as Error;
    use crate::production::{ProductionTls, ProductionTlsConfig, StaticIssuer};
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{ServerName, UnixTime};
    use std::sync::Arc;

    const NOW: i64 = 1_800_000_000; // 2027-01-15, fixed test clock

    fn hierarchy() -> (CaAuthority, CaAuthority) {
        let root = CaAuthority::generate_root("QFRemote Root CA", 3650, NOW).expect("root");
        let intermediate = root
            .issue_intermediate("QFRemote Issuing CA", 1825, NOW)
            .expect("intermediate");
        (root, intermediate)
    }

    fn verify_chain(root_der: &[u8], leaf_der: &[u8], intermediate_der: &[u8], at: i64) -> bool {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(root_der.to_vec()))
            .expect("root anchor");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .expect("verifier");
        verifier
            .verify_server_cert(
                &CertificateDer::from(leaf_der.to_vec()),
                &[CertificateDer::from(intermediate_der.to_vec())],
                &ServerName::try_from("relay.example.invalid").expect("name"),
                &[],
                UnixTime::since_unix_epoch(std::time::Duration::from_secs(at as u64)),
            )
            .is_ok()
    }

    #[test]
    fn root_intermediate_leaf_chain_validates() {
        let (root, intermediate) = hierarchy();
        let leaf = intermediate
            .issue_leaf(&["relay.example.invalid"], 90, NOW)
            .expect("leaf");
        assert_eq!(leaf.chain_der.len(), 2);
        assert_eq!(leaf.chain_der[1], intermediate.cert_der());
        assert!(verify_chain(
            root.cert_der(),
            &leaf.chain_der[0],
            &leaf.chain_der[1],
            NOW + 60
        ));
        // Expired leaf (past 90 days) must not validate.
        assert!(!verify_chain(
            root.cert_der(),
            &leaf.chain_der[0],
            &leaf.chain_der[1],
            NOW + 91 * 86_400
        ));
        // A different root must not validate this chain.
        let other_root =
            CaAuthority::generate_root("Other Root CA", 3650, NOW).expect("other root");
        assert!(!verify_chain(
            other_root.cert_der(),
            &leaf.chain_der[0],
            &leaf.chain_der[1],
            NOW + 60
        ));
    }

    #[test]
    fn tiers_cannot_cross_issue() {
        let (root, intermediate) = hierarchy();
        assert!(root
            .issue_leaf(&["relay.example.invalid"], 90, NOW)
            .is_err());
        assert!(intermediate.issue_intermediate("Sub CA", 365, NOW).is_err());
        // Online issuer refuses to hold the root.
        assert!(CaIssuer::new(root, intermediate.cert_der().to_vec(), 90).is_err());
    }

    #[test]
    fn validity_caps_and_parent_lifetime_enforced() {
        assert!(CaAuthority::generate_root("Root", ROOT_MAX_VALIDITY_DAYS + 1, NOW).is_err());
        assert!(CaAuthority::generate_root("Root", 0, NOW).is_err());
        let root = CaAuthority::generate_root("Root", 365, NOW).expect("root");
        // Intermediate longer than the root's remaining life.
        assert!(root.issue_intermediate("Issuing", 366, NOW).is_err());
        let intermediate = root
            .issue_intermediate("Issuing", 365, NOW)
            .expect("intermediate");
        assert!(intermediate
            .issue_leaf(&["relay.example.invalid"], LEAF_MAX_VALIDITY_DAYS + 1, NOW)
            .is_err());
        // Leaf issued near intermediate expiry cannot outlive it.
        assert!(intermediate
            .issue_leaf(&["relay.example.invalid"], 90, NOW + 300 * 86_400)
            .is_err());
    }

    #[test]
    fn test_only_mark_refused_for_production_ca() {
        assert!(CaAuthority::generate_root("QFCORE-TEST-ONLY", 365, NOW).is_err());
        assert!(CaAuthority::generate_root("test only ca", 365, NOW).is_err());
        assert!(CaAuthority::generate_root("", 365, NOW).is_err());
    }

    #[test]
    fn from_parts_round_trip_and_mismatch_rejected() {
        let (root, intermediate) = hierarchy();
        let loaded = CaAuthority::from_parts(
            CaKind::Intermediate,
            intermediate.cert_der().to_vec(),
            &intermediate.key_der(),
            NOW + 60,
        )
        .expect("load intermediate");
        let leaf = loaded
            .issue_leaf(&["relay.example.invalid"], 90, NOW + 60)
            .expect("leaf from loaded intermediate");
        assert!(verify_chain(
            root.cert_der(),
            &leaf.chain_der[0],
            &leaf.chain_der[1],
            NOW + 120
        ));
        // Wrong tier declaration.
        assert!(CaAuthority::from_parts(
            CaKind::Root,
            intermediate.cert_der().to_vec(),
            &intermediate.key_der(),
            NOW + 60,
        )
        .is_err());
        // Mismatched key (root key with intermediate cert).
        assert!(CaAuthority::from_parts(
            CaKind::Intermediate,
            intermediate.cert_der().to_vec(),
            &root.key_der(),
            NOW + 60,
        )
        .is_err());
        // Leaf certificate is not a CA.
        assert!(CaAuthority::from_parts(
            CaKind::Intermediate,
            leaf.chain_der[0].clone(),
            &leaf.key_der,
            NOW + 60,
        )
        .is_err());
        // Expired at load time.
        assert!(CaAuthority::from_parts(
            CaKind::Intermediate,
            intermediate.cert_der().to_vec(),
            &intermediate.key_der(),
            NOW + 2000 * 86_400,
        )
        .is_err());
    }

    #[test]
    fn ca_issuer_feeds_production_tls() {
        let (root, intermediate) = hierarchy();
        let root_der = root.cert_der().to_vec();
        let (this_update, next_update) = (NOW, NOW + 7 * 86_400);
        let root_crl = root
            .issue_crl(&[], this_update, next_update)
            .expect("root crl");
        let issuing_crl = intermediate
            .issue_crl(&[], this_update, next_update)
            .expect("issuing crl");
        let issuer = CaIssuer::new(intermediate, root_der.clone(), 90).expect("ca issuer");
        assert_eq!(issuer.root_der(), root_der.as_slice());
        // ProductionTls loads identity through the CA issuer; the
        // client side anchors at the root and pins the leaf.
        let issued = issuer.issue("relay.example.invalid").expect("issue");
        let pin = CertificatePin::from_cert_der(&issued.chain_der[0]);
        let static_issuer =
            StaticIssuer::new(issued.chain_der.clone(), issued.key_der.clone()).expect("static");
        let tls = ProductionTls::from_issuer(
            &static_issuer,
            ProductionTlsConfig {
                server_name: "relay.example.invalid".to_owned(),
                pins: vec![pin],
                roots_der: vec![root_der],
                crls_der: vec![root_crl, issuing_crl],
                ocsp_der: Vec::new(),
            },
        )
        .expect("production tls");
        assert_eq!(tls.leaf_pin(), pin);
        assert!(tls.rustls_server_config().is_ok());
        assert!(tls.rustls_client_config().is_ok());
    }

    #[test]
    fn ocsp_good_leaf_accepted_and_revoked_leaf_refused() {
        let (root, intermediate) = hierarchy();
        let (this_update, next_update) = (NOW, NOW + 7 * 86_400);
        let root_crl = root.issue_crl(&[], this_update, next_update).unwrap();
        let issuing_crl = intermediate
            .issue_crl(&[], this_update, next_update)
            .unwrap();
        let leaf = intermediate
            .issue_leaf(&["relay.example.invalid"], 90, NOW)
            .unwrap();
        let leaf_good = crate::ocsp::issue_ocsp_response(
            &intermediate,
            &leaf.chain_der[0],
            crate::ocsp::OcspCertStatus::Good,
            this_update,
            next_update,
        )
        .unwrap();
        let issuing_good = crate::ocsp::issue_ocsp_response(
            &root,
            intermediate.cert_der(),
            crate::ocsp::OcspCertStatus::Good,
            this_update,
            next_update,
        )
        .unwrap();
        let pin = CertificatePin::from_cert_der(&leaf.chain_der[0]);
        let issuer = StaticIssuer::new(leaf.chain_der.clone(), leaf.key_der.clone()).unwrap();
        let tls = ProductionTls::from_issuer(
            &issuer,
            ProductionTlsConfig {
                server_name: "relay.example.invalid".into(),
                pins: vec![pin],
                roots_der: vec![root.cert_der().to_vec()],
                crls_der: vec![root_crl.clone(), issuing_crl.clone()],
                ocsp_der: vec![leaf_good.clone(), issuing_good.clone()],
            },
        )
        .unwrap();
        tls.verify_server_certificate(
            &leaf.chain_der[0],
            &[intermediate.cert_der()],
            "relay.example.invalid",
            NOW + 60,
        )
        .expect("good OCSP plus empty-of-this-serial CRL accepts");

        let revoked = crate::ocsp::issue_ocsp_response(
            &intermediate,
            &leaf.chain_der[0],
            crate::ocsp::OcspCertStatus::Revoked {
                revoked_at_unix: NOW,
            },
            this_update,
            next_update,
        )
        .unwrap();
        let refused = ProductionTls::from_issuer(
            &issuer,
            ProductionTlsConfig {
                server_name: "relay.example.invalid".into(),
                pins: vec![pin],
                roots_der: vec![root.cert_der().to_vec()],
                crls_der: vec![root_crl, issuing_crl],
                ocsp_der: vec![revoked, issuing_good, leaf_good],
            },
        )
        .unwrap();
        assert!(
            refused
                .verify_server_certificate(
                    &leaf.chain_der[0],
                    &[intermediate.cert_der()],
                    "relay.example.invalid",
                    NOW + 60,
                )
                .is_err(),
            "a revoked OCSP response must not lose to a good one or to a CRL that omits the serial"
        );
    }

    #[test]
    fn pin_rotation_overlap_then_retire() {
        let (_root, intermediate) = hierarchy();
        let old_leaf = intermediate
            .issue_leaf(&["relay.example.invalid"], 90, NOW)
            .expect("old leaf");
        let new_leaf = intermediate
            .issue_leaf(&["relay.example.invalid"], 90, NOW)
            .expect("new leaf");
        let old_pin = CertificatePin::from_cert_der(&old_leaf.chain_der[0]);
        let new_pin = CertificatePin::from_cert_der(&new_leaf.chain_der[0]);
        assert_ne!(old_pin, new_pin);

        let mut set = PinSet::new(old_pin);
        assert!(set.matches(&old_leaf.chain_der[0]));
        assert!(!set.matches(&new_leaf.chain_der[0]));

        set.begin_rotation(new_pin).expect("begin rotation");
        assert!(set.matches(&old_leaf.chain_der[0]));
        assert!(set.matches(&new_leaf.chain_der[0]));
        // Idempotent re-publish.
        set.begin_rotation(new_pin).expect("idempotent");
        assert_eq!(set.pins().len(), 2);

        // Text round-trip preserves the overlap.
        let parsed = PinSet::parse(&set.render()).expect("parse pin set");
        assert_eq!(parsed, set);

        set.complete_rotation(new_pin).expect("complete rotation");
        assert!(!set.matches(&old_leaf.chain_der[0]));
        assert!(set.matches(&new_leaf.chain_der[0]));
        // Cannot complete to a pin clients never received.
        assert!(set.complete_rotation(old_pin).is_err());
    }

    #[test]
    fn pin_set_parse_rejects_garbage() {
        assert!(PinSet::parse("").is_err());
        assert!(PinSet::parse("# only comments\n").is_err());
        assert!(PinSet::parse("not-hex\n").is_err());
        let pin = CertificatePin::from_cert_der(b"leaf");
        let dup = format!("{}\n{}\n", pin.to_hex(), pin.to_hex());
        assert!(PinSet::parse(&dup).is_err());
        let too_many = (0..=PIN_SET_MAX_PINS)
            .map(|i| CertificatePin::from_cert_der(&[i as u8]).to_hex())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(PinSet::parse(&too_many).is_err());
    }

    fn crl_bounds() -> (i64, i64) {
        (NOW, NOW + 7 * 86_400)
    }

    fn client_with_crls(
        identity: &IssuedCertificate,
        root_der: &[u8],
        pins: Vec<CertificatePin>,
        crls: Vec<Vec<u8>>,
    ) -> ProductionTls {
        let issuer = StaticIssuer::new(identity.chain_der.clone(), identity.key_der.clone())
            .expect("issuer");
        ProductionTls::from_issuer(
            &issuer,
            ProductionTlsConfig {
                server_name: "relay.example.invalid".to_owned(),
                pins,
                roots_der: vec![root_der.to_vec()],
                crls_der: crls,
                ocsp_der: Vec::new(),
            },
        )
        .expect("production tls")
    }

    fn assert_cert_error(err: Error, expected: rustls::CertificateError) {
        match err {
            Error::Tls(rustls::Error::InvalidCertificate(got)) => {
                assert_eq!(got, expected, "certificate error {got:?}")
            }
            other => panic!("expected a certificate error, got {other}"),
        }
    }

    /// Revoked leaf is rejected by the production verifier; a leaf
    /// the same CRLs do not list is accepted. Both leaves are
    /// pinned, so the pin check is not what distinguishes them.
    #[test]
    fn revoked_certificate_rejected_and_valid_certificate_accepted() {
        let (root, intermediate) = hierarchy();
        let good = intermediate
            .issue_leaf(&["relay.example.invalid"], 90, NOW)
            .expect("good leaf");
        let revoked_leaf = intermediate
            .issue_leaf(&["relay.example.invalid"], 90, NOW)
            .expect("revoked leaf");
        let (this_update, next_update) = crl_bounds();
        let revoked =
            RevokedCertificate::from_certificate(&revoked_leaf.chain_der[0], NOW).expect("serial");
        let root_crl = root
            .issue_crl(&[], this_update, next_update)
            .expect("root crl");
        let issuing_crl = intermediate
            .issue_crl(std::slice::from_ref(&revoked), this_update, next_update)
            .expect("issuing crl");
        let good_pin = CertificatePin::from_cert_der(&good.chain_der[0]);
        let revoked_pin = CertificatePin::from_cert_der(&revoked_leaf.chain_der[0]);
        let tls = client_with_crls(
            &good,
            root.cert_der(),
            vec![good_pin, revoked_pin],
            vec![root_crl, issuing_crl],
        );
        // The handshake config is the same verifier the direct check uses.
        assert!(tls.rustls_client_config().is_ok());

        let at = NOW + 60;
        tls.verify_server_certificate(
            &good.chain_der[0],
            &[&good.chain_der[1]],
            "relay.example.invalid",
            at,
        )
        .expect("unlisted leaf must be accepted");
        let rejected = tls
            .verify_server_certificate(
                &revoked_leaf.chain_der[0],
                &[&revoked_leaf.chain_der[1]],
                "relay.example.invalid",
                at,
            )
            .expect_err("revoked leaf must be rejected");
        assert_cert_error(rejected, rustls::CertificateError::Revoked);

        // The same leaf is accepted when the CRL does not list it:
        // rejection above is the revocation entry, not a second identity.
        let clear_crl = intermediate
            .issue_crl(&[], this_update, next_update)
            .expect("clear issuing crl");
        let root_crl = root
            .issue_crl(&[], this_update, next_update)
            .expect("root crl");
        let accepting = client_with_crls(
            &good,
            root.cert_der(),
            vec![good_pin, revoked_pin],
            vec![root_crl, clear_crl],
        );
        accepting
            .verify_server_certificate(
                &revoked_leaf.chain_der[0],
                &[&revoked_leaf.chain_der[1]],
                "relay.example.invalid",
                at,
            )
            .expect("leaf absent from the CRL must be accepted");
    }

    /// A revoked intermediate fails the chain check even when the
    /// leaf itself is not on the intermediate CRL.
    #[test]
    fn revoked_intermediate_rejects_otherwise_valid_leaf() {
        let (root, intermediate) = hierarchy();
        let leaf = intermediate
            .issue_leaf(&["relay.example.invalid"], 90, NOW)
            .expect("leaf");
        let (this_update, next_update) = crl_bounds();
        let revoked_ca =
            RevokedCertificate::from_certificate(intermediate.cert_der(), NOW).expect("serial");
        let root_crl = root
            .issue_crl(std::slice::from_ref(&revoked_ca), this_update, next_update)
            .expect("root crl");
        let issuing_crl = intermediate
            .issue_crl(&[], this_update, next_update)
            .expect("issuing crl");
        let tls = client_with_crls(
            &leaf,
            root.cert_der(),
            vec![CertificatePin::from_cert_der(&leaf.chain_der[0])],
            vec![root_crl, issuing_crl],
        );
        let rejected = tls
            .verify_server_certificate(
                &leaf.chain_der[0],
                &[&leaf.chain_der[1]],
                "relay.example.invalid",
                NOW + 60,
            )
            .expect_err("revoked intermediate must fail the chain");
        assert_cert_error(rejected, rustls::CertificateError::Revoked);
    }

    /// Missing or non-authoritative CRLs fail closed. An expired
    /// list does not become "not revoked".
    #[test]
    fn revocation_status_fails_closed() {
        let (root, intermediate) = hierarchy();
        let leaf = intermediate
            .issue_leaf(&["relay.example.invalid"], 90, NOW)
            .expect("leaf");
        let pin = CertificatePin::from_cert_der(&leaf.chain_der[0]);
        let issuer =
            StaticIssuer::new(leaf.chain_der.clone(), leaf.key_der.clone()).expect("issuer");
        let without_crl = ProductionTls::from_issuer(
            &issuer,
            ProductionTlsConfig {
                server_name: "relay.example.invalid".to_owned(),
                pins: vec![pin],
                roots_der: vec![root.cert_der().to_vec()],
                crls_der: Vec::new(),
                ocsp_der: Vec::new(),
            },
        )
        .expect("identity loads");
        assert!(
            without_crl.rustls_client_config().is_err(),
            "CA-anchored client must not skip revocation by omitting CRLs"
        );

        let (this_update, next_update) = crl_bounds();
        // A different name, so the foreign CRL is not authoritative
        // for our issuer (a same-name CRL would fail the signature
        // instead, which is a different closed failure).
        let other_root =
            CaAuthority::generate_root("Other Root CA", 3650, NOW).expect("other root");
        let other_intermediate = other_root
            .issue_intermediate("Other Issuing CA", 1825, NOW)
            .expect("other intermediate");
        let foreign_crl = other_intermediate
            .issue_crl(&[], this_update, next_update)
            .expect("foreign crl");
        let root_crl = root
            .issue_crl(&[], this_update, next_update)
            .expect("root crl");
        let unknown = client_with_crls(
            &leaf,
            root.cert_der(),
            vec![pin],
            vec![root_crl, foreign_crl],
        );
        let rejected = unknown
            .verify_server_certificate(
                &leaf.chain_der[0],
                &[&leaf.chain_der[1]],
                "relay.example.invalid",
                NOW + 60,
            )
            .expect_err("a CRL from another issuer is not a pass");
        assert_cert_error(rejected, rustls::CertificateError::UnknownRevocationStatus);

        let expired_root = root
            .issue_crl(&[], NOW - 86_400, NOW)
            .expect("expired root crl");
        let expired_issuing = intermediate
            .issue_crl(&[], NOW - 86_400, NOW)
            .expect("expired issuing crl");
        let stale = client_with_crls(
            &leaf,
            root.cert_der(),
            vec![pin],
            vec![expired_root, expired_issuing],
        );
        let rejected = stale
            .verify_server_certificate(
                &leaf.chain_der[0],
                &[&leaf.chain_der[1]],
                "relay.example.invalid",
                NOW + 60,
            )
            .expect_err("expired CRL must not authorize the leaf");
        match rejected {
            Error::Tls(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ExpiredRevocationListContext { .. },
            )) => {}
            other => panic!("expected an expired CRL, got {other}"),
        }
    }
}
