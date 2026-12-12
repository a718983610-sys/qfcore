//! Server control wire format (server-local, pre-schema).
//!
//! Every control message is one transport frame whose payload is:
//! `tag: u8` followed by length-prefixed fields. Strings and byte
//! blobs are `u32 BE length || bytes`; integers are big-endian fixed
//! width; capability lists are `u32 count || u16 proto numbers`.
//! Decoding is strict: trailing bytes, truncated fields, invalid UTF-8
//! and unknown capability numbers are all protocol errors, never
//! silently ignored.

use qfcore_protocol::Capability;

use crate::client::ChannelKind;
use crate::registry::DeviceInfo;
use crate::server::ServerError;

pub const TAG_REGISTER: u8 = 1;
pub const TAG_CONNECT: u8 = 2;
pub const TAG_LIST: u8 = 3;
pub const TAG_CHALLENGE: u8 = 10;
pub const TAG_PROOF: u8 = 11;
pub const TAG_OK: u8 = 20;
pub const TAG_ERROR: u8 = 21;
pub const TAG_ACCEPTED: u8 = 22;
pub const TAG_DEVICE_LIST: u8 = 23;
pub const TAG_OFFER: u8 = 30;
pub const TAG_OFFER_RESPONSE: u8 = 31;
pub const TAG_HEARTBEAT: u8 = 32;
pub const TAG_CHANNEL: u8 = 40;

#[derive(Default)]
pub struct Writer(Vec<u8>);

impl Writer {
    pub fn new(tag: u8) -> Self {
        Self(vec![tag])
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.0.extend_from_slice(&(v.len() as u32).to_be_bytes());
        self.0.extend_from_slice(v);
        self
    }
    pub fn fixed(&mut self, v: &[u8]) -> &mut Self {
        self.0.extend_from_slice(v);
        self
    }
    pub fn string(&mut self, v: &str) -> &mut Self {
        self.bytes(v.as_bytes())
    }
    pub fn capabilities(&mut self, caps: &[Capability]) -> &mut Self {
        self.0.extend_from_slice(&(caps.len() as u32).to_be_bytes());
        for cap in caps {
            self.0.extend_from_slice(&cap.proto_number().to_be_bytes());
        }
        self
    }
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Result<(u8, Self), ServerError> {
        let (tag, rest) = buf
            .split_first()
            .ok_or_else(|| ServerError::protocol("empty control frame"))?;
        Ok((*tag, Self { buf: rest, pos: 0 }))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], ServerError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.buf.len())
            .ok_or_else(|| ServerError::protocol("truncated control frame"))?;
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    pub fn u8(&mut self) -> Result<u8, ServerError> {
        Ok(self.take(1)?[0])
    }
    pub fn u64(&mut self) -> Result<u64, ServerError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes(b.try_into().expect("8 bytes")))
    }
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], ServerError> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }
    pub fn bytes(&mut self) -> Result<Vec<u8>, ServerError> {
        let len = u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")) as usize;
        // A single field may not exceed the transport frame cap; the
        // frame itself is already bounded, this only stops absurd
        // length claims from being treated as truncation elsewhere.
        if len > qfcore_transport::MAX_ENVELOPE_BYTES {
            return Err(ServerError::protocol("control field too large"));
        }
        Ok(self.take(len)?.to_vec())
    }
    pub fn string(&mut self) -> Result<String, ServerError> {
        String::from_utf8(self.bytes()?)
            .map_err(|_| ServerError::protocol("control string is not UTF-8"))
    }
    pub fn capabilities(&mut self) -> Result<Vec<Capability>, ServerError> {
        let count = u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")) as usize;
        if count > 64 {
            return Err(ServerError::protocol("capability list too large"));
        }
        let mut caps = Vec::with_capacity(count);
        for _ in 0..count {
            let n = u16::from_be_bytes(self.take(2)?.try_into().expect("2 bytes"));
            caps.push(capability_from_proto(n)?);
        }
        Ok(caps)
    }
    pub fn finish(&self) -> Result<(), ServerError> {
        if self.pos != self.buf.len() {
            return Err(ServerError::protocol("trailing bytes in control frame"));
        }
        Ok(())
    }
}

pub fn capability_from_proto(n: u16) -> Result<Capability, ServerError> {
    Ok(match n {
        1 => Capability::ViewDesktop,
        2 => Capability::InputKeyboard,
        3 => Capability::InputPointer,
        4 => Capability::ClipboardRead,
        5 => Capability::ClipboardWrite,
        6 => Capability::FileRead,
        7 => Capability::FileWrite,
        8 => Capability::AutomationExecute,
        _ => return Err(ServerError::protocol("unknown capability number")),
    })
}

pub fn encode_error(err: &ServerError) -> Vec<u8> {
    let mut w = Writer::new(TAG_ERROR);
    w.string(err.code()).string(&err.to_string());
    w.finish()
}

pub fn decode_error(reader: &mut Reader<'_>) -> ServerError {
    let code = reader.string().unwrap_or_else(|_| "PROTOCOL".into());
    let message = reader.string().unwrap_or_default();
    ServerError::remote(code, message)
}

pub fn encode_device_list(devices: &[DeviceInfo]) -> Vec<u8> {
    let mut w = Writer::new(TAG_DEVICE_LIST);
    w.0.extend_from_slice(&(devices.len() as u32).to_be_bytes());
    for d in devices {
        w.string(&d.device_id)
            .string(&d.name)
            .string(&d.platform)
            .capabilities(&d.capabilities)
            .u8(u8::from(d.online))
            .u8(u8::from(d.busy));
    }
    w.finish()
}

pub fn decode_device_list(reader: &mut Reader<'_>) -> Result<Vec<DeviceInfo>, ServerError> {
    let count = u32::from_be_bytes(reader.take(4)?.try_into().expect("4 bytes")) as usize;
    if count > 100_000 {
        return Err(ServerError::protocol("device list too large"));
    }
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        out.push(DeviceInfo {
            device_id: reader.string()?,
            name: reader.string()?,
            platform: reader.string()?,
            capabilities: reader.capabilities()?,
            online: reader.u8()? != 0,
            busy: reader.u8()? != 0,
        });
    }
    Ok(out)
}

pub fn encode_channel_header(session_id: [u8; 16], kind: ChannelKind) -> Vec<u8> {
    let mut w = Writer::new(TAG_CHANNEL);
    w.fixed(&session_id).u8(kind.wire());
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_roundtrip_and_strictness() {
        let mut w = Writer::new(TAG_CONNECT);
        w.string("acct")
            .string("dev")
            .capabilities(&[Capability::ViewDesktop, Capability::FileRead]);
        let frame = w.finish();
        let (tag, mut r) = Reader::new(&frame).unwrap();
        assert_eq!(tag, TAG_CONNECT);
        assert_eq!(r.string().unwrap(), "acct");
        assert_eq!(r.string().unwrap(), "dev");
        assert_eq!(
            r.capabilities().unwrap(),
            vec![Capability::ViewDesktop, Capability::FileRead]
        );
        r.finish().unwrap();

        let mut bad = frame.clone();
        bad.push(0);
        let (_, mut r) = Reader::new(&bad).unwrap();
        let _ = r.string().unwrap();
        let _ = r.string().unwrap();
        let _ = r.capabilities().unwrap();
        assert!(r.finish().is_err());
        assert!(Reader::new(&[]).is_err());
        assert!(capability_from_proto(99).is_err());
    }
}
