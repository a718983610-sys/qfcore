//! QFCT v1 application wire format (new in this crate; see `WIRE.md`).
//!
//! The frozen protocol (`proto/qfcore/v1/core.proto`) defines only
//! Handshake / Authorization / Control / Error envelopes: it has no
//! device-list, desktop-frame or file-transfer messages. Those ride
//! here as QFCT v1 payloads inside the transport's single LP4 framing
//! (`QuicSendStream::send_frame`). The agent handshake itself is NOT
//! redefined: it stays the protocol Envelope flow on its own stream.
//!
//! Payload layout: magic `QFCT` | version u8 (=1) | type u8 | fields.
//! Integers are big-endian; strings/byte blobs are u32-length-prefixed
//! UTF-8 / raw bytes. Unknown type or version is rejected, never
//! silently ignored. Error codes reuse PROTOCOL-v1 §8 names.

use crate::display_compat::{DisplayId, DisplayInfo, Scale};
use qfcore_protocol::authorization::Capability;
use qfcore_protocol::credential::IssuedAuthorization;
use qfcore_protocol::signature::AuthorizationPayloadV1;

use crate::{ControllerError, DeviceInfo, RemoteEntry};

pub const MAGIC: &[u8; 4] = b"QFCT";
pub const VERSION: u8 = 1;

pub mod msg {
    pub const AUTH_REQ: u8 = 1;
    pub const AUTH_OK: u8 = 2;
    pub const ERROR: u8 = 3;
    pub const LIST_REQ: u8 = 4;
    pub const LIST_RESP: u8 = 5;
    pub const OPEN_REQ: u8 = 6;
    pub const OPEN_OK: u8 = 7;
    pub const CHANNEL_HELLO: u8 = 8;
    pub const DESKTOP_FRAME: u8 = 9;
    pub const KEYFRAME_REQ: u8 = 10;
    pub const INPUT_EVENT: u8 = 11;
    pub const RELEASE_ALL: u8 = 12;
    pub const FILE_LIST_REQ: u8 = 13;
    pub const FILE_LIST_RESP: u8 = 14;
    pub const FILE_GET_REQ: u8 = 15;
    pub const FILE_MANIFEST: u8 = 16;
    pub const FILE_CHUNK: u8 = 17;
    pub const FILE_DONE: u8 = 18;
    pub const FILE_PUT_REQ: u8 = 19;
    pub const FILE_BITMAP: u8 = 20;
    pub const FILE_ACK: u8 = 21;
}

pub mod channel {
    pub const HANDSHAKE: u8 = 0;
    pub const DESKTOP: u8 = 1;
    pub const INPUT: u8 = 2;
    pub const FILE: u8 = 3;
}

#[derive(Default)]
pub struct Writer(pub Vec<u8>);
impl Writer {
    pub fn new(kind: u8) -> Self {
        let mut w = Writer(Vec::new());
        w.0.extend_from_slice(MAGIC);
        w.0.push(VERSION);
        w.0.push(kind);
        w
    }
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    pub fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub fn i32(&mut self, v: i32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub fn bytes(&mut self, v: &[u8]) {
        self.u32(v.len() as u32);
        self.0.extend_from_slice(v);
    }
    pub fn fixed(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    pub fn str(&mut self, v: &str) {
        self.bytes(v.as_bytes());
    }
    pub fn opt_bytes(&mut self, v: Option<&[u8]>) {
        match v {
            Some(b) => {
                self.bool(true);
                self.bytes(b);
            }
            None => self.bool(false),
        }
    }
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Result<(u8, Self), ControllerError> {
        if buf.len() < 6 || &buf[0..4] != MAGIC {
            return Err(ControllerError::decode("bad QFCT magic"));
        }
        if buf[4] != VERSION {
            return Err(ControllerError::decode(format!(
                "unsupported QFCT version {}",
                buf[4]
            )));
        }
        Ok((buf[5], Reader { buf, pos: 6 }))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], ControllerError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| ControllerError::decode("length overflow"))?;
        if end > self.buf.len() {
            return Err(ControllerError::decode("truncated QFCT message"));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8, ControllerError> {
        Ok(self.take(1)?[0])
    }
    pub fn bool(&mut self) -> Result<bool, ControllerError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ControllerError::decode("bad bool")),
        }
    }
    pub fn u32(&mut self) -> Result<u32, ControllerError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn i32(&mut self) -> Result<i32, ControllerError> {
        Ok(i32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64, ControllerError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn bytes(&mut self) -> Result<Vec<u8>, ControllerError> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], ControllerError> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    pub fn str(&mut self) -> Result<String, ControllerError> {
        String::from_utf8(self.bytes()?)
            .map_err(|_| ControllerError::decode("invalid UTF-8 string"))
    }
    pub fn opt_bytes(&mut self) -> Result<Option<Vec<u8>>, ControllerError> {
        if self.bool()? {
            Ok(Some(self.bytes()?))
        } else {
            Ok(None)
        }
    }
    pub fn finish(self) -> Result<(), ControllerError> {
        if self.pos != self.buf.len() {
            return Err(ControllerError::decode("trailing bytes in QFCT message"));
        }
        Ok(())
    }
}

pub fn capability_to_u8(c: Capability) -> u8 {
    match c {
        Capability::ViewDesktop => 1,
        Capability::InputKeyboard => 2,
        Capability::InputPointer => 3,
        Capability::ClipboardRead => 4,
        Capability::ClipboardWrite => 5,
        Capability::FileRead => 6,
        Capability::FileWrite => 7,
        Capability::AutomationExecute => 8,
    }
}
pub fn capability_from_u8(v: u8) -> Result<Capability, ControllerError> {
    Ok(match v {
        1 => Capability::ViewDesktop,
        2 => Capability::InputKeyboard,
        3 => Capability::InputPointer,
        4 => Capability::ClipboardRead,
        5 => Capability::ClipboardWrite,
        6 => Capability::FileRead,
        7 => Capability::FileWrite,
        // 8 = automation.execute, reserved/forbidden in v1: reject.
        _ => return Err(ControllerError::decode(format!("unknown capability {v}"))),
    })
}

/// Encode an issued credential (payload fields + COSE_Sign1 bytes),
/// mirroring the Authorization proto fields 1..12.
pub fn write_credential(w: &mut Writer, issued: &IssuedAuthorization) {
    let p = issued.payload();
    w.str(&p.issuer);
    w.str(&p.kid);
    w.str(&p.account_id);
    w.str(&p.device_id);
    w.fixed(&p.session_id);
    w.u64(p.generation);
    w.u32(p.capabilities.len() as u32);
    for c in &p.capabilities {
        w.u8(capability_to_u8(*c));
    }
    w.u64(p.issued_at_ms);
    w.u64(p.not_before_ms);
    w.u64(p.expires_at_ms);
    w.fixed(&p.credential_id);
    w.bytes(issued.sign1_bytes());
}

pub fn read_credential(r: &mut Reader) -> Result<IssuedAuthorization, ControllerError> {
    let issuer = r.str()?;
    let kid = r.str()?;
    let account_id = r.str()?;
    let device_id = r.str()?;
    let session_id = r.fixed::<16>()?;
    let generation = r.u64()?;
    let n = r.u32()?;
    if n > 16 {
        return Err(ControllerError::decode("too many capabilities"));
    }
    let mut capabilities = Vec::new();
    for _ in 0..n {
        capabilities.push(capability_from_u8(r.u8()?)?);
    }
    let payload = AuthorizationPayloadV1 {
        issuer,
        kid,
        account_id,
        device_id,
        session_id,
        generation,
        capabilities,
        issued_at_ms: r.u64()?,
        not_before_ms: r.u64()?,
        expires_at_ms: r.u64()?,
        credential_id: r.fixed::<16>()?,
        has_unknown_security_field: false,
    };
    let sign1 = r.bytes()?;
    Ok(IssuedAuthorization::from_signed_parts(payload, sign1))
}

pub fn write_device(w: &mut Writer, d: &DeviceInfo) {
    w.str(&d.id);
    w.str(&d.name);
    w.str(&d.platform);
    w.bool(d.online);
}
pub fn read_device(r: &mut Reader) -> Result<DeviceInfo, ControllerError> {
    Ok(DeviceInfo {
        id: r.str()?,
        name: r.str()?,
        platform: r.str()?,
        online: r.bool()?,
    })
}

pub fn write_display(w: &mut Writer, d: &DisplayInfo) {
    w.u32(d.id.as_u32());
    w.i32(d.origin_x);
    w.i32(d.origin_y);
    w.u32(d.width_px);
    w.u32(d.height_px);
    w.u32(d.scale.num);
    w.u32(d.scale.den);
}
pub fn read_display(r: &mut Reader) -> Result<DisplayInfo, ControllerError> {
    Ok(DisplayInfo {
        id: DisplayId(r.u32()?),
        origin_x: r.i32()?,
        origin_y: r.i32()?,
        width_px: r.u32()?,
        height_px: r.u32()?,
        scale: Scale::new(r.u32()?, r.u32()?).map_err(|e| ControllerError::decode(e.as_str()))?,
    })
}

pub fn write_entry(w: &mut Writer, e: &RemoteEntry) {
    w.str(&e.name);
    w.bool(e.is_dir);
    w.u64(e.size);
}
pub fn read_entry(r: &mut Reader) -> Result<RemoteEntry, ControllerError> {
    Ok(RemoteEntry {
        name: r.str()?,
        is_dir: r.bool()?,
        size: r.u64()?,
    })
}

pub fn error_message(code: &str, detail: &str, retryable: bool) -> Vec<u8> {
    let mut w = Writer::new(msg::ERROR);
    w.str(code);
    w.str(detail);
    w.bool(retryable);
    w.0
}
pub fn read_error(r: &mut Reader) -> Result<ControllerError, ControllerError> {
    Ok(ControllerError::Remote {
        code: r.str()?,
        detail: r.str()?,
        retryable: r.bool()?,
    })
}
