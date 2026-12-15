//! Offline OCSP responses for the private CA (RFC 6960 profile).
//!
//! rustls 0.23 records a stapled OCSP blob and does not check it, so
//! this module is the revocation decision. The issuing CA signs a
//! BasicOCSPResponse; clients receive it the same way they receive
//! CRLs (configuration, not a fetch during the handshake). A response
//! is authoritative only for the certificate whose serial it names,
//! only inside `thisUpdate`/`nextUpdate`, and only when the ECDSA
//! P-256 signature verifies under the issuer certificate.
//!
//! The profile is intentionally narrow and fails closed outside it:
//! one successful (`0`) OCSPResponse, `id-pkix-ocsp-basic`, responder
//! id by name, SHA-256 CertID, a single SingleResponse, no extensions,
//! no embedded certs. `good` / `revoked` / `unknown` are the only
//! statuses. `unknown` is not a pass.

use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED_SIGNING,
};
use sha2::{Digest, Sha256};

use crate::ca::{CaAuthority, CRL_MAX_VALIDITY_DAYS};
use crate::error::TransportError as Error;

/// Hard cap on one encoded OCSP response. Larger inputs are refused
/// before they are parsed.
pub const OCSP_RESPONSE_MAX_BYTES: usize = 16 * 1024;

/// Certificate status carried by one SingleResponse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspCertStatus {
    /// Serial is not revoked as of this response.
    Good,
    /// Serial was revoked at `revoked_at_unix`.
    Revoked { revoked_at_unix: i64 },
    /// The responder will not say. Callers must fail closed.
    Unknown,
}

/// Sign an OCSP response for `subject_cert_der` with this authority.
///
/// The subject's issuer name must be this authority's subject. A root
/// therefore answers for intermediates, and an intermediate answers
/// for leaves. The window is capped at [`CRL_MAX_VALIDITY_DAYS`].
pub fn issue_ocsp_response(
    authority: &CaAuthority,
    subject_cert_der: &[u8],
    status: OcspCertStatus,
    this_update_unix: i64,
    next_update_unix: i64,
) -> Result<Vec<u8>, Error> {
    check_window(this_update_unix, next_update_unix)?;
    if let OcspCertStatus::Revoked { revoked_at_unix } = status {
        if revoked_at_unix < 0 || revoked_at_unix > next_update_unix {
            return Err(Error::InvalidValue(
                "OCSP revocation time is outside the response window",
            ));
        }
    }
    let issuer = parse_cert(authority.cert_der())?;
    let subject = parse_cert(subject_cert_der)?;
    if subject.issuer_dn != issuer.subject_dn {
        return Err(Error::InvalidValue(
            "OCSP subject was not issued by this authority",
        ));
    }
    let tbs = response_data(
        &issuer.subject_dn,
        this_update_unix,
        &cert_id(&issuer, &subject)?,
        status,
        this_update_unix,
        next_update_unix,
    )?;
    let rng = SystemRandom::new();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &authority.key_der(), &rng)
            .map_err(|_| Error::InvalidValue("CA key cannot sign an OCSP response"))?;
    let raw = key
        .sign(&rng, &tbs)
        .map_err(|_| Error::InvalidValue("OCSP signature failed"))?;
    if raw.as_ref().len() != 64 {
        return Err(Error::InvalidValue(
            "OCSP signature has an unexpected length",
        ));
    }
    let signature = der_ecdsa_sig(raw.as_ref());
    let basic = der_seq(&[
        tbs.as_slice(),
        alg_ecdsa_sha256().as_slice(),
        der_bit_string(&signature).as_slice(),
    ]);
    let response_bytes = der_explicit(
        0,
        &der_seq(&[oid_basic_ocsp().as_slice(), der_octet(&basic).as_slice()]),
    );
    let response = der_seq(&[der_enumerated(0).as_slice(), response_bytes.as_slice()]);
    if response.len() > OCSP_RESPONSE_MAX_BYTES {
        return Err(Error::InvalidValue("OCSP response exceeds the size cap"));
    }
    Ok(response)
}

/// Verify `response_der` against `issuer_cert_der` for `subject_cert_der`
/// at `now_unix`.
///
/// `Ok(None)` means the blob is not a currently applicable response for
/// this issuer and subject (wrong signature, different serial, or outside
/// the validity window). `Ok(Some(status))` means the issuer signed that
/// status for this subject and the window contains `now_unix`. A signed
/// response whose producedAt is inconsistent is an error: it is about
/// this certificate and must not be skipped.
pub fn classify_ocsp_response(
    response_der: &[u8],
    issuer_cert_der: &[u8],
    subject_cert_der: &[u8],
    now_unix: i64,
) -> Result<Option<OcspCertStatus>, Error> {
    if response_der.is_empty() || response_der.len() > OCSP_RESPONSE_MAX_BYTES || now_unix < 0 {
        return Ok(None);
    }
    let Some(basic) = unwrap_ocsp_response(response_der) else {
        return Ok(None);
    };
    let Some(parsed) = parse_basic(&basic) else {
        return Ok(None);
    };
    let issuer = match parse_cert(issuer_cert_der) {
        Ok(cert) => cert,
        Err(_) => return Ok(None),
    };
    let subject = match parse_cert(subject_cert_der) {
        Ok(cert) => cert,
        Err(_) => return Ok(None),
    };
    let public = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &issuer.spki_point);
    if public.verify(&parsed.tbs, &parsed.signature).is_err() {
        return Ok(None);
    }
    if parsed.responder_dn != issuer.subject_dn {
        return Ok(None);
    }
    let expect = match cert_id(&issuer, &subject) {
        Ok(id) => id,
        Err(_) => return Ok(None),
    };
    if parsed.cert_id != expect {
        return Ok(None);
    }
    if parsed.produced_at < parsed.this_update || parsed.produced_at >= parsed.next_update {
        return Err(Error::InvalidValue(
            "OCSP producedAt is outside the signed window",
        ));
    }
    if now_unix < parsed.this_update || now_unix >= parsed.next_update {
        return Ok(None);
    }
    let span = parsed.next_update - parsed.this_update;
    if span > i64::from(CRL_MAX_VALIDITY_DAYS) * 86_400 {
        return Err(Error::InvalidValue(
            "OCSP validity exceeds the allowed window",
        ));
    }
    Ok(Some(parsed.status))
}

/// Among `responses`, require one in-window `good` status for
/// `subject_cert_der` signed by one of `issuer_ders`.
///
/// A signed in-window `revoked` or `unknown` fails closed even if
/// another response says `good`. Responses that do not apply (other
/// serial, other issuer, expired window) are skipped.
pub fn require_good_ocsp(
    responses: &[Vec<u8>],
    issuer_ders: &[&[u8]],
    subject_cert_der: &[u8],
    now_unix: i64,
) -> Result<(), Error> {
    if responses.is_empty() || issuer_ders.is_empty() {
        return Err(Error::InvalidValue(
            "OCSP check has no response or no issuer",
        ));
    }
    let mut good = false;
    for response in responses {
        for issuer in issuer_ders {
            match classify_ocsp_response(response, issuer, subject_cert_der, now_unix)? {
                None => {}
                Some(OcspCertStatus::Good) => good = true,
                Some(OcspCertStatus::Revoked { .. }) => {
                    return Err(Error::InvalidValue("certificate is revoked by OCSP"));
                }
                Some(OcspCertStatus::Unknown) => {
                    return Err(Error::InvalidValue(
                        "OCSP status is unknown; revocation fails closed",
                    ));
                }
            }
        }
    }
    if good {
        Ok(())
    } else {
        Err(Error::InvalidValue(
            "no in-window OCSP good response covers this certificate",
        ))
    }
}

struct ParsedCert {
    subject_dn: Vec<u8>,
    issuer_dn: Vec<u8>,
    serial: Vec<u8>,
    spki_point: Vec<u8>,
    spki_bits: Vec<u8>,
}

fn parse_cert(der: &[u8]) -> Result<ParsedCert, Error> {
    let (_, parsed) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| Error::InvalidValue("certificate DER does not parse"))?;
    let point = parsed.public_key().subject_public_key.data.to_vec();
    if point.first() != Some(&0x04) || point.len() != 65 {
        return Err(Error::InvalidValue(
            "OCSP issuer key is not an uncompressed P-256 point",
        ));
    }
    Ok(ParsedCert {
        subject_dn: parsed.subject().as_raw().to_vec(),
        issuer_dn: parsed.issuer().as_raw().to_vec(),
        serial: unsigned(parsed.raw_serial()).to_vec(),
        spki_point: point,
        spki_bits: parsed.public_key().subject_public_key.data.to_vec(),
    })
}

fn cert_id(issuer: &ParsedCert, subject: &ParsedCert) -> Result<Vec<u8>, Error> {
    if subject.serial.is_empty() || subject.serial.len() > 20 {
        return Err(Error::InvalidValue("certificate serial is not usable"));
    }
    let name_hash = Sha256::digest(&issuer.subject_dn);
    let key_hash = Sha256::digest(&issuer.spki_bits);
    Ok(der_seq(&[
        alg_sha256().as_slice(),
        der_octet(&name_hash).as_slice(),
        der_octet(&key_hash).as_slice(),
        der_integer_unsigned(&subject.serial).as_slice(),
    ]))
}

fn response_data(
    responder_dn: &[u8],
    produced_at: i64,
    cert_id: &[u8],
    status: OcspCertStatus,
    this_update: i64,
    next_update: i64,
) -> Result<Vec<u8>, Error> {
    let single = der_seq(&[
        cert_id,
        status_der(status)?.as_slice(),
        der_generalized(this_update)?.as_slice(),
        der_explicit(0, &der_generalized(next_update)?).as_slice(),
    ]);
    Ok(der_seq(&[
        der_explicit(1, responder_dn).as_slice(),
        der_generalized(produced_at)?.as_slice(),
        der_seq(&[single.as_slice()]).as_slice(),
    ]))
}

fn status_der(status: OcspCertStatus) -> Result<Vec<u8>, Error> {
    match status {
        OcspCertStatus::Good => Ok(vec![0x80, 0x00]),
        OcspCertStatus::Unknown => Ok(vec![0x82, 0x00]),
        OcspCertStatus::Revoked { revoked_at_unix } => {
            let time = der_generalized(revoked_at_unix)?;
            Ok(der_tlv(0xa1, &time))
        }
    }
}

struct ParsedBasic {
    tbs: Vec<u8>,
    signature: Vec<u8>,
    responder_dn: Vec<u8>,
    cert_id: Vec<u8>,
    status: OcspCertStatus,
    this_update: i64,
    next_update: i64,
    produced_at: i64,
}

fn unwrap_ocsp_response(der: &[u8]) -> Option<Vec<u8>> {
    let mut cur = Cursor::new(der);
    let body = cur.seq()?;
    if !cur.empty() {
        return None;
    }
    let mut cur = Cursor::new(body);
    let status = cur.tag(0x0a)?;
    if status != [0] {
        return None;
    }
    let bytes = cur.explicit(0)?;
    if !cur.empty() {
        return None;
    }
    let mut cur = Cursor::new(bytes);
    let inner = cur.seq()?;
    if !cur.empty() {
        return None;
    }
    let mut cur = Cursor::new(inner);
    let oid = cur.tag(0x06)?;
    if oid != oid_basic_body() {
        return None;
    }
    let basic = cur.tag(0x04)?.to_vec();
    if !cur.empty() {
        return None;
    }
    Some(basic)
}

fn parse_basic(basic: &[u8]) -> Option<ParsedBasic> {
    let mut cur = Cursor::new(basic);
    let outer = cur.seq()?;
    if !cur.empty() {
        return None;
    }
    let mut cur = Cursor::new(outer);
    let tbs_start = cur.pos();
    let _ = cur.seq()?;
    let tbs = cur.raw_from(tbs_start)?.to_vec();
    let alg = cur.seq()?;
    if alg != alg_ecdsa_sha256_body() {
        return None;
    }
    let signature = cur.bit_string()?;
    if !cur.empty() {
        return None;
    }
    let mut tbs_cur = Cursor::new(&tbs);
    let tbs_body = tbs_cur.seq()?;
    if !tbs_cur.empty() {
        return None;
    }
    let mut cur = Cursor::new(tbs_body);
    let responder_dn = cur.explicit(1)?.to_vec();
    let produced_at = parse_generalized(cur.tag(0x18)?)?;
    let responses = cur.seq()?;
    if !cur.empty() {
        return None;
    }
    let mut responses = Cursor::new(responses);
    let one = responses.seq()?;
    if !responses.empty() {
        return None;
    }
    let mut one = Cursor::new(one);
    let cert_id_start = one.pos();
    let _ = one.seq()?;
    let cert_id = one.raw_from(cert_id_start)?.to_vec();
    let status = parse_status(&mut one)?;
    let this_update = parse_generalized(one.tag(0x18)?)?;
    let next = one.explicit(0)?;
    let mut next_cur = Cursor::new(next);
    let next_update = parse_generalized(next_cur.tag(0x18)?)?;
    if !next_cur.empty() || !one.empty() {
        return None;
    }
    Some(ParsedBasic {
        tbs,
        signature: signature.to_vec(),
        responder_dn,
        cert_id,
        status,
        this_update,
        next_update,
        produced_at,
    })
}

fn parse_status(cur: &mut Cursor<'_>) -> Option<OcspCertStatus> {
    let tag = *cur.peek()?;
    match tag {
        0x80 => {
            let body = cur.tag(0x80)?;
            if body.is_empty() {
                Some(OcspCertStatus::Good)
            } else {
                None
            }
        }
        0x82 => {
            let body = cur.tag(0x82)?;
            if body.is_empty() {
                Some(OcspCertStatus::Unknown)
            } else {
                None
            }
        }
        0xa1 => {
            let body = cur.tag(0xa1)?;
            let mut inner = Cursor::new(body);
            let when = parse_generalized(inner.tag(0x18)?)?;
            if !inner.empty() {
                return None;
            }
            Some(OcspCertStatus::Revoked {
                revoked_at_unix: when,
            })
        }
        _ => None,
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    i: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, i: 0 }
    }
    fn pos(&self) -> usize {
        self.i
    }
    fn empty(&self) -> bool {
        self.i == self.data.len()
    }
    fn peek(&self) -> Option<&u8> {
        self.data.get(self.i)
    }
    fn raw_from(&self, start: usize) -> Option<&'a [u8]> {
        self.data.get(start..self.i)
    }
    fn seq(&mut self) -> Option<&'a [u8]> {
        self.tag(0x30)
    }
    fn explicit(&mut self, n: u8) -> Option<&'a [u8]> {
        // EXPLICIT wraps one full inner TLV. Return that TLV, not
        // its body, so a Name compares against `X509Name::as_raw`.
        let tagged = self.tag(0xa0 | n)?;
        let mut inner = Cursor::new(tagged);
        let start = inner.pos();
        let _ = inner.take_tlv()?;
        if !inner.empty() {
            return None;
        }
        inner.raw_from(start)
    }
    fn bit_string(&mut self) -> Option<&'a [u8]> {
        let body = self.tag(0x03)?;
        if body.first() != Some(&0) {
            return None;
        }
        Some(&body[1..])
    }
    fn tag(&mut self, expect: u8) -> Option<&'a [u8]> {
        if self.data.get(self.i).copied() != Some(expect) {
            return None;
        }
        self.take_tlv()
    }
    fn take_tlv(&mut self) -> Option<&'a [u8]> {
        let _tag = *self.data.get(self.i)?;
        self.i += 1;
        let (len, used) = read_len(self.data.get(self.i..)?)?;
        self.i += used;
        let start = self.i;
        let end = start.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        self.i = end;
        self.data.get(start..end)
    }
}

fn read_len(data: &[u8]) -> Option<(usize, usize)> {
    let first = *data.first()?;
    if first < 0x80 {
        return Some((usize::from(first), 1));
    }
    let octets = usize::from(first & 0x7f);
    if octets == 0 || octets > 3 || data.len() < 1 + octets {
        return None;
    }
    let mut len = 0usize;
    for byte in &data[1..1 + octets] {
        len = len.checked_shl(8)?.checked_add(usize::from(*byte))?;
    }
    if len < 128 || (octets > 1 && data[1] == 0) {
        return None;
    }
    Some((len, 1 + octets))
}

fn parse_generalized(bytes: &[u8]) -> Option<i64> {
    if bytes.len() != 15 || bytes[14] != b'Z' {
        return None;
    }
    let text = std::str::from_utf8(&bytes[..14]).ok()?;
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = |i: usize| text[i..i + 2].parse::<i32>().ok();
    let year: i32 = text[0..4].parse().ok()?;
    let month = n(4)?;
    let day = n(6)?;
    let hour = n(8)?;
    let minute = n(10)?;
    let second = n(12)?;
    let date = time::Date::from_calendar_date(
        year,
        time::Month::try_from(u8::try_from(month).ok()?).ok()?,
        u8::try_from(day).ok()?,
    )
    .ok()?;
    let clock = time::Time::from_hms(
        u8::try_from(hour).ok()?,
        u8::try_from(minute).ok()?,
        u8::try_from(second).ok()?,
    )
    .ok()?;
    Some(
        time::PrimitiveDateTime::new(date, clock)
            .assume_utc()
            .unix_timestamp(),
    )
}

fn check_window(this_update: i64, next_update: i64) -> Result<(), Error> {
    if this_update < 0 || next_update <= this_update {
        return Err(Error::InvalidValue(
            "OCSP next update must be after this update",
        ));
    }
    let span = next_update - this_update;
    if span > i64::from(CRL_MAX_VALIDITY_DAYS) * 86_400 {
        return Err(Error::InvalidValue(
            "OCSP validity exceeds the allowed window for a published response",
        ));
    }
    Ok(())
}

fn unsigned(raw: &[u8]) -> &[u8] {
    let mut out = raw;
    while out.len() > 1 && out[0] == 0 {
        out = &out[1..];
    }
    out
}

fn der_integer_unsigned(raw: &[u8]) -> Vec<u8> {
    let body = unsigned(raw);
    let mut padded = body.to_vec();
    if padded.is_empty() || padded[0] & 0x80 != 0 {
        padded.insert(0, 0);
    }
    der_tlv(0x02, &padded)
}

fn der_ecdsa_sig(raw64: &[u8]) -> Vec<u8> {
    let r = der_integer_unsigned(&raw64[..32]);
    let s = der_integer_unsigned(&raw64[32..]);
    der_seq(&[r.as_slice(), s.as_slice()])
}

fn der_generalized(unix: i64) -> Result<Vec<u8>, Error> {
    let dt = time::OffsetDateTime::from_unix_timestamp(unix)
        .map_err(|_| Error::InvalidValue("OCSP time is out of range"))?;
    let text = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    );
    Ok(der_tlv(0x18, text.as_bytes()))
}

fn der_enumerated(value: u8) -> Vec<u8> {
    der_tlv(0x0a, &[value])
}

fn der_octet(body: &[u8]) -> Vec<u8> {
    der_tlv(0x04, body)
}

fn der_bit_string(body: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(body.len() + 1);
    raw.push(0);
    raw.extend_from_slice(body);
    der_tlv(0x03, &raw)
}

fn der_explicit(n: u8, inner_tlv: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | n, inner_tlv)
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(part);
    }
    der_tlv(0x30, &body)
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(tag);
    let len = body.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 65536 {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    }
    out.extend_from_slice(body);
    out
}

fn alg_sha256() -> Vec<u8> {
    der_seq(&[oid_sha256().as_slice(), &[0x05, 0x00][..]])
}

fn alg_ecdsa_sha256() -> Vec<u8> {
    der_seq(&[oid_ecdsa_sha256().as_slice()])
}

fn oid_sha256() -> Vec<u8> {
    der_tlv(
        0x06,
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
    )
}

fn oid_ecdsa_sha256() -> Vec<u8> {
    der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])
}

fn oid_basic_ocsp() -> Vec<u8> {
    der_tlv(0x06, oid_basic_body())
}

fn oid_basic_body() -> &'static [u8] {
    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01]
}

fn alg_ecdsa_sha256_body() -> &'static [u8] {
    // SEQUENCE body of the AlgorithmIdentifier we emit: the OID TLV.
    // Computed once from the same encoder so the parser cannot drift.
    // 06 08 2a 86 48 ce 3d 04 03 02
    &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::CaKind;

    const NOW: i64 = 1_800_000_000;

    fn pair() -> (CaAuthority, CaAuthority, Vec<u8>) {
        let root = CaAuthority::generate_root("QFRemote Root CA", 3650, NOW).unwrap();
        let intermediate = root
            .issue_intermediate("QFRemote Issuing CA", 1825, NOW)
            .unwrap();
        let leaf = intermediate
            .issue_leaf(&["relay.example.invalid"], 90, NOW)
            .unwrap();
        (root, intermediate, leaf.chain_der[0].clone())
    }

    #[test]
    fn good_round_trip_and_revoked_unknown_and_window() {
        let (root, intermediate, leaf) = pair();
        let next = NOW + 7 * 86_400;
        let good =
            issue_ocsp_response(&intermediate, &leaf, OcspCertStatus::Good, NOW, next).unwrap();
        assert_eq!(
            classify_ocsp_response(&good, intermediate.cert_der(), &leaf, NOW).unwrap(),
            Some(OcspCertStatus::Good)
        );
        // The root did not issue the leaf. Its key must not make this good.
        assert_eq!(
            classify_ocsp_response(&good, root.cert_der(), &leaf, NOW).unwrap(),
            None
        );
        // Outside the window is not a current decision.
        assert_eq!(
            classify_ocsp_response(&good, intermediate.cert_der(), &leaf, next).unwrap(),
            None
        );
        let revoked = issue_ocsp_response(
            &intermediate,
            &leaf,
            OcspCertStatus::Revoked {
                revoked_at_unix: NOW,
            },
            NOW,
            next,
        )
        .unwrap();
        assert!(matches!(
            classify_ocsp_response(&revoked, intermediate.cert_der(), &leaf, NOW + 10).unwrap(),
            Some(OcspCertStatus::Revoked { .. })
        ));
        let unknown =
            issue_ocsp_response(&intermediate, &leaf, OcspCertStatus::Unknown, NOW, next).unwrap();
        assert_eq!(
            classify_ocsp_response(&unknown, intermediate.cert_der(), &leaf, NOW).unwrap(),
            Some(OcspCertStatus::Unknown)
        );
        // A flipped signature is not applicable, and a set with only
        // that response does not pass.
        let mut flipped = good.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0xff;
        assert_eq!(
            classify_ocsp_response(&flipped, intermediate.cert_der(), &leaf, NOW).unwrap(),
            None
        );
        assert!(require_good_ocsp(&[flipped], &[intermediate.cert_der()], &leaf, NOW).is_err());
        assert!(require_good_ocsp(
            std::slice::from_ref(&revoked),
            &[intermediate.cert_der()],
            &leaf,
            NOW
        )
        .is_err());
        // Conflict: a good response does not outvote revoked.
        assert!(require_good_ocsp(
            &[good.clone(), revoked],
            &[intermediate.cert_der()],
            &leaf,
            NOW
        )
        .is_err());
        assert!(require_good_ocsp(
            std::slice::from_ref(&good),
            &[intermediate.cert_der()],
            &leaf,
            NOW
        )
        .is_ok());
        // Intermediate is covered by the root, not by itself.
        let issuing = issue_ocsp_response(
            &root,
            intermediate.cert_der(),
            OcspCertStatus::Good,
            NOW,
            next,
        )
        .unwrap();
        assert!(
            require_good_ocsp(&[issuing], &[root.cert_der()], intermediate.cert_der(), NOW).is_ok()
        );
        assert!(issue_ocsp_response(&root, &leaf, OcspCertStatus::Good, NOW, next).is_err());
        let _ = CaKind::Root;
    }
}
