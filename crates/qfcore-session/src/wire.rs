//! QFCT v1 — the unified application wire format (kernel integration).
//!
//! One format for all three ends, defined here in the session crate
//! (the layer server / agent / controller all share) instead of each
//! end inventing its own: the controller line's QFCT v1 is the trunk,
//! extended with the agent-registration and session-offer messages the
//! server line previously carried in its own tag format, and the
//! agent's bring-up tag format is deleted. The frozen protocol
//! (`proto/qfcore/v1/core.proto`) still owns identity, credentials and
//! the session handshake: handshake Envelope frames ride the control
//! channel under the reserved session tag [`TAG_HANDSHAKE_FRAME`]
//! (payload = bare Envelope bytes, no QFCT magic — the protocol layer
//! parses them through its trusted receive path, never this module).
//!
//! Payload layout: magic `QFCT` | version u8 (=1) | type u8 | fields.
//! Integers are big-endian; strings/byte blobs are u32-length-prefixed
//! UTF-8 / raw bytes; capability lists are `u32 count || u8 each`
//! (numbers below). Unknown type or version is rejected, never
//! silently ignored. Error codes reuse PROTOCOL-v1 §8 names plus the
//! server matchmaking codes (`DEVICE_OFFLINE`, `UNAUTHORIZED`,
//! `DEVICE_BUSY`, `AGENT_REJECTED`, `REVOKED`, `REGISTRATION_DENIED`).
//!
//! On a session channel the message tag equals the QFCT type number,
//! so a relay can forward by tag without parsing payloads.
//!
//! Message table (type: fields):
//! ```text
//!  1 AUTH_REQ        {account_id, credential: opt<credential>,
//!                      account_token: opt<str>}
//!                     account_token is appended. A frame that stops
//!                     after credential still parses (no token).
//!  2 AUTH_OK         {account_id}
//!  3 ERROR           {code, detail, retryable, trace_id: opt<str>,
//!                      session_id: opt<bytes16>,
//!                      generation: opt<u64>}  (correlation/binding
//!                      fields appended; pre-B-16 peers omit them
//!                      and pre-binding peers omit generation —
//!                      both still readable, PROTOCOL-v1 §8
//!                      requires trace_id + session_id when known)
//!  4 LIST_REQ        {}
//!  5 LIST_RESP       {devices[]}
//!  6 OPEN_REQ        {device_id, requested_capabilities[]}
//!  7 OPEN_OK         {device_id, session_id, generation, credential,
//!                      device_public_key, displays[], recovery_token}
//!  8 CHANNEL_HELLO   reserved (superseded by the session-layer hello)
//!  9 DESKTOP_FRAME   {seq, width, height, keyframe, base_seq, codec, payload}
//! 10 KEYFRAME_REQ    {display_id, last_good_seq}
//! 11 INPUT_EVENT     {generation, input_seq, kind, fields}  kinds: 1 move, 2 button,
//!                      3 wheel, 4 key, 5 text (see controller/agent code)
//! 12 RELEASE_ALL     {generation, input_seq, keys[], buttons[]}
//! 13 FILE_LIST_REQ   {path}
//! 14 FILE_LIST_RESP  {entries[]}
//! 15 FILE_GET_REQ    {path, manifest: opt<bytes>, bitmap: opt<bytes>}
//! 16 FILE_MANIFEST   {manifest}
//! 17 FILE_CHUNK      {chunk_frame}
//! 18 FILE_DONE       {}
//! 19 FILE_PUT_REQ    {path, manifest}
//! 20 FILE_BITMAP     {bitmap}
//! 21 FILE_ACK        {bitmap}  selective ack, batched (P1-04):
//!                      agent -> controller every 16 accepted
//!                      upload chunks; FILE_DONE is the final ack
//! 22 REGISTER_REQ    {device_id, name, platform, capabilities[], public_key}
//! 23 REGISTER_CHALLENGE {nonce, expires_at_ms}
//! 24 REGISTER_PROOF  {proof}
//! 25 REGISTER_OK     {device_id}
//! 26 HEARTBEAT       {counter}
//! 27 SESSION_OFFER   {session_id, account_id, generation,
//!                      capabilities[], lock_required, lease_ms}
//!                      lease_ms = server's remaining lease for
//!                      the session at offer time (A-06: the
//!                      agent seeds its single lease deadline
//!                      from it, capped at the local 30 s max)
//! 28 OFFER_RESPONSE  {session_id, accepted, displays[], detail}
//! 29 SESSION_CLOSE   {reason, session_id: opt<bytes16>, generation: opt<u64>} (end -> server)
//! 30 SESSION_CLOSED  {reason, session_id: opt<bytes16>,
//!                      generation: opt<u64>}  (server -> both ends:
//!                      session is over; binding fields appended,
//!                      legacy {reason}-only frames still readable.
//!                      A bound notice for another session/generation
//!                      must not kill the current session — A-10)
//! 31 LEASE_RENEW_REQ {session_id, generation, seq}
//!                      (agent -> server; seq is a per-runner
//!                      monotonic renewal sequence, A-06)
//! 32 LEASE_RENEW_OK  {session_id, generation, seq, lease_ms}
//!                      (server -> agent; echoes the request's
//!                      generation+seq so the agent accepts only
//!                      the confirmation bound to its outstanding
//!                      request — stale/replayed OKs never extend)
//! 33 RECOVER_REQ     {session_id, recovery_token} (controller -> server:
//!                      re-authenticated recovery of a transport-lost
//!                      session; token is single-use, rotated per
//!                      successful recovery. Re-presenting the
//!                      just-consumed token on the connection that
//!                      recovered is idempotent: the same RECOVER_OK
//!                      is returned and generation does not advance
//!                      again. Any other connection is refused.)
//! 34 RECOVER_OK      {device_id, session_id, generation, credential,
//!                      device_public_key, displays[], recovery_token}
//! 35 SESSION_TRANSPORT_LOST {session_id, generation} (server -> agent:
//!                      controller transport lost; drop unconfirmed
//!                      input, release keys, await recovery offer)
//! 36 DESKTOP_FRAME_CHUNK {display_id, seq, width, height, keyframe, base_seq,
//!                      codec, chunk_index, chunk_count,
//!                      total_payload_len, payload}
//! 37 CLIPBOARD_GET_REQ {format}
//! 38 CLIPBOARD_SET_REQ {format, data}
//! 39 CLIPBOARD_DATA    {format, data}
//! 40 CLIPBOARD_SET_OK  {}
//! 41 AUDIO_START_REQ {format, sample_rate, channels}
//!                      (controller -> agent, desktop channel;
//!                      needs `audio.listen`)
//! 42 AUDIO_STOP_REQ  {} (controller -> agent, desktop channel)
//! 43 AUDIO_FRAME     {seq, timestamp_ms, format, sample_rate,
//!                      channels, pcm} (agent -> controller,
//!                      desktop channel, 20 ms PCM frames)
//! 44 AUDIO_START_OK  {format, sample_rate, channels}
//!                      (agent -> controller: stream running with
//!                      this negotiated shape; refusal is ERROR)
//! 45 DISPLAYS_CHANGED {set_generation, displays[]}  (agent -> controller,
//!                      desktop channel: hotplug / resolution / scale
//!                      change; per-display baselines rebuild.
//!                      Renumbered from 41 at integration: 41-44 were
//!                      taken by P1-07 audio, merged first.)
//! 46 SELECT_DISPLAY   {display_id, enabled}  (controller -> agent,
//!                      desktop channel: start/stop that display's
//!                      independent frame stream)
//! 47 INPUT_RECEIPT   {generation, input_seq, status, code, detail}
//!                      (agent -> controller, input channel; status
//!                      1 executed, 2 rejected with §8 code; P1-09.
//!                      Renumbered from 41 at integration: 41-46 were
//!                      taken by P1-07 audio and P1-08 displays.)
//! ```
//! `AUTH_REQ`'s `account_token` is the account-authority token (hex
//! canonical claims || Ed25519 signature). When the field is present
//! the server verifies the signature and the account is the one
//! inside the token; a self-reported `account_id` that disagrees is
//! refused. A frame with no token is the development path, where
//! `account_id` is still asserted by the client. An explicit empty
//! token is malformed, not "no token": it must not fall back to the
//! self-reported account.
//! Frames whose encoded payload fits one message keep the legacy
//! DESKTOP_FRAME shape; larger frames (P1-03) are split into
//! DESKTOP_FRAME_CHUNK messages of at most
//! [`DESKTOP_CHUNK_DATA_MAX_BYTES`] payload bytes each. The receiver
//! reassembles by (seq, chunk_index); an incomplete frame superseded
//! by a newer seq is discarded whole — never decoded partially — and
//! recovery is a keyframe request.
//! Desktop frames carry `display_id` (P1-08): each display is an
//! independent stream with its own seq space, encoder/decoder baseline
//! and keyframe requests. `SELECT_DISPLAY` starts/stops one stream
//! (default: the agent's configured display only); `DISPLAYS_CHANGED`
//! announces hotplug / resolution / scale changes with a fresh display
//! set generation, after which affected displays restart from a
//! keyframe. Pointer input carries the display id plus virtual-screen
//! physical coordinates (negative origins included); the agent rejects
//! a landing outside the claimed display's current rectangle.
//! Clipboard messages ride the file channel (relayed end-to-end,
//! 1 MiB cap; the control channel terminates at the server).
//! Read and write are independent capabilities
//! (`clipboard.read` / `clipboard.write`); format 1 = UTF-8 text
//! (capped at [`CLIPBOARD_TEXT_MAX_BYTES`]), format 2 = PNG image
//! (capped at [`CLIPBOARD_IMAGE_MAX_BYTES`]), format 3 = file
//! list (see [`encode_clipboard_file_list`], capped at
//! [`CLIPBOARD_FILE_LIST_MAX_BYTES`]). Unknown formats are
//! explicitly refused with `CLIPBOARD_FORMAT_UNSUPPORTED`; every
//! format passes the same capability gate and size refusal
//! (`FRAME_TOO_LARGE`), never truncation.
//! Audio (P1-07) rides the desktop (media) channel under the
//! independent `audio.listen` capability: format 1 = PCM s16le
//! (implemented, 20 ms frames), format 2 (Opus) is reserved and
//! refused with `AUDIO_FORMAT_UNSUPPORTED`; an unavailable device
//! source refuses with `AUDIO_UNAVAILABLE`. No capability is
//! `UNAUTHORIZED` at the agent gate, never a silent stream.
//! File paths are strings interpreted by the agent against its
//! allow-list roots (relative paths resolve under a root; see the
//! agent file service). Desktop codec 1 payload is the agent's
//! XOR-diff + op-RLE format (`0x00 <len:u32> <literal>` /
//! `0x01 <len:u32> <byte>`); keyframes encode packed BGRA directly,
//! deltas encode `current XOR previous`. Desktop codec 2 payload is
//! one H.264 Annex-B access unit (hardware only when that encoder
//! actually opened; otherwise software libx264, else the sender
//! stays on codec 1).

use qfcore_protocol::authorization::Capability;
use qfcore_protocol::credential::IssuedAuthorization;
use qfcore_protocol::display_compat::{DisplayId, DisplayInfo, Scale};
use qfcore_protocol::signature::AuthorizationPayloadV1;

pub const MAGIC: &[u8; 4] = b"QFCT";
pub const VERSION: u8 = 1;

/// Session tag for protocol handshake Envelope frames on the control
/// channel. Not a QFCT message: payload is the bare Envelope.
pub const TAG_HANDSHAKE_FRAME: u16 = 100;

/// Session tag for transparent-relay key-exchange frames on the
/// control channel (stage 3). Not a QFCT message: payload is a
/// `transparent::key_exchange` frame. The server forwards it
/// verbatim to the peer inside an active session, exactly like
/// handshake frames; it learns only ephemeral public keys.
pub const TAG_RELAY_KEY_FRAME: u16 = 101;

pub mod msg {
    pub const AUTH_REQ: u8 = 1;
    pub const AUTH_OK: u8 = 2;
    pub const ERROR: u8 = 3;
    pub const LIST_REQ: u8 = 4;
    pub const LIST_RESP: u8 = 5;
    pub const OPEN_REQ: u8 = 6;
    pub const OPEN_OK: u8 = 7;
    /// Reserved: channel identification is the session-layer hello.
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
    pub const REGISTER_REQ: u8 = 22;
    pub const REGISTER_CHALLENGE: u8 = 23;
    pub const REGISTER_PROOF: u8 = 24;
    pub const REGISTER_OK: u8 = 25;
    pub const HEARTBEAT: u8 = 26;
    pub const SESSION_OFFER: u8 = 27;
    pub const OFFER_RESPONSE: u8 = 28;
    pub const SESSION_CLOSE: u8 = 29;
    pub const SESSION_CLOSED: u8 = 30;
    /// Agent -> server: renew the active session lease
    /// {session_id, generation, seq} (P0-09; every 10 s). `seq`
    /// binds the confirmation to this request (A-06).
    pub const LEASE_RENEW_REQ: u8 = 31;
    /// Server -> agent: lease renewed
    /// {session_id, generation, seq, lease_ms}, echoing the
    /// request binding. The agent caps lease_ms at its local
    /// 30 s maximum and ignores unbound/stale confirmations.
    pub const LEASE_RENEW_OK: u8 = 32;
    /// Controller -> server: recover a transport-lost session
    /// {session_id, recovery_token} (P0-11). The token proves this
    /// controller held the session; account identity comes from the
    /// re-authenticated connection, never from the request body.
    pub const RECOVER_REQ: u8 = 33;
    /// Server -> controller: recovery accepted, same shape as
    /// OPEN_OK with generation advanced by exactly one and a fresh
    /// recovery token.
    pub const RECOVER_OK: u8 = 34;
    /// Server -> agent: controller transport lost
    /// {session_id, generation}; the session is recoverable until
    /// its lease deadline, it is NOT closed.
    pub const SESSION_TRANSPORT_LOST: u8 = 35;
    /// Agent -> controller: one chunk of an oversize desktop frame
    /// (P1-03); see module docs. Renumbered from 33 at integration:
    /// 33-35 were taken by P0-11 recovery, merged first.
    pub const DESKTOP_FRAME_CHUNK: u8 = 36;
    /// Controller -> agent: read clipboard {format} (file channel;
    /// needs `clipboard.read`). Renumbered from 33 at integration.
    pub const CLIPBOARD_GET_REQ: u8 = 37;
    /// Controller -> agent: write clipboard {format, data}
    /// (file channel; needs `clipboard.write`).
    pub const CLIPBOARD_SET_REQ: u8 = 38;
    /// Agent -> controller: clipboard contents {format, data}.
    pub const CLIPBOARD_DATA: u8 = 39;
    /// Agent -> controller: clipboard write applied.
    pub const CLIPBOARD_SET_OK: u8 = 40;
    /// Controller -> agent: start audio {format, sample_rate,
    /// channels} (desktop channel; needs `audio.listen`, P1-07).
    pub const AUDIO_START_REQ: u8 = 41;
    /// Controller -> agent: stop audio {} (desktop channel).
    pub const AUDIO_STOP_REQ: u8 = 42;
    /// Agent -> controller: one 20 ms audio frame {seq,
    /// timestamp_ms, format, sample_rate, channels, pcm}.
    pub const AUDIO_FRAME: u8 = 43;
    /// Agent -> controller: audio running {format, sample_rate,
    /// channels} (negotiated shape; refusal is ERROR).
    pub const AUDIO_START_OK: u8 = 44;
    /// Agent -> controller: display set changed (P1-08 hotplug /
    /// resolution / DPI scale) {set_generation, displays[]}.
    /// Renumbered from 41 at integration: 41-44 were taken by
    /// P1-07 audio, merged first.
    pub const DISPLAYS_CHANGED: u8 = 45;
    /// Controller -> agent: select/deselect one display's frame
    /// stream {display_id, enabled} (P1-08).
    pub const SELECT_DISPLAY: u8 = 46;
    /// Agent -> controller: input effect receipt (P1-09).
    /// Renumbered from 41 at integration: 41-46 were taken by
    /// P1-07 audio and P1-08 displays, merged first.
    /// {generation, input_seq, status, code, detail} on the input
    /// channel. Every sequenced input batch (INPUT_EVENT /
    /// RELEASE_ALL) gets exactly one receipt: executed, or
    /// rejected with the §8 code — never silence that a caller
    /// could mistake for success.
    pub const INPUT_RECEIPT: u8 = 47;
}

/// Input receipt status values (P1-09).
pub mod input_receipt_status {
    pub const EXECUTED: u8 = 1;
    pub const REJECTED: u8 = 2;
}

/// One input effect receipt (P1-09). `code` is empty when
/// executed; when rejected it is the PROTOCOL-v1 §8 code and
/// `detail` is log-safe (no payload echo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputReceipt {
    pub generation: u64,
    pub input_seq: u64,
    pub executed: bool,
    pub code: String,
    pub detail: String,
}

impl InputReceipt {
    pub fn executed(generation: u64, input_seq: u64) -> Self {
        Self {
            generation,
            input_seq,
            executed: true,
            code: String::new(),
            detail: String::new(),
        }
    }
    pub fn rejected(generation: u64, input_seq: u64, code: &str, detail: &str) -> Self {
        Self {
            generation,
            input_seq,
            executed: false,
            code: code.into(),
            detail: detail.into(),
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(msg::INPUT_RECEIPT);
        w.u64(self.generation);
        w.u64(self.input_seq);
        w.u8(if self.executed {
            input_receipt_status::EXECUTED
        } else {
            input_receipt_status::REJECTED
        });
        // B-11/B-13: receipt code contained, detail sanitized,
        // same as ERROR frames.
        if self.code.is_empty() {
            w.str("");
        } else {
            w.str(qfcore_protocol::contract::contain_wire_error_code(
                &self.code,
            ));
        }
        w.str(&qfcore_protocol::contract::sanitize_wire_error_detail(
            &self.detail,
        ));
        w.finish()
    }
    /// Decode from a reader positioned after the type byte.
    pub fn decode(r: &mut Reader<'_>) -> WireResult<Self> {
        let generation = r.u64()?;
        let input_seq = r.u64()?;
        let executed = match r.u8()? {
            input_receipt_status::EXECUTED => true,
            input_receipt_status::REJECTED => false,
            other => return Err(WireError::new(format!("bad input receipt status {other}"))),
        };
        let code = r.str()?;
        let detail = r.str()?;
        r.finish_ref()?;
        if executed && !code.is_empty() {
            return Err(WireError::new("executed receipt carries a code"));
        }
        if !executed && code.is_empty() {
            return Err(WireError::new("rejected receipt without a code"));
        }
        Ok(Self {
            generation,
            input_seq,
            executed,
            code,
            detail,
        })
    }
}

/// Unified desktop-frame memory budget (P1-03), shared by agent,
/// relay-agnostic wire validation and controller so the three caps
/// cannot drift apart: decoded BGRA, encoded payload, per-message
/// chunk data. A frame exceeding the encoded cap is dropped whole
/// by the sender (keyframe requested); a receiver rejects chunk
/// headers declaring more before allocating.
pub const MAX_DESKTOP_RAW_BYTES: usize = qfcore_protocol::budget::MAX_DESKTOP_RAW_BYTES;
pub const MAX_DESKTOP_ENCODED_BYTES: usize = qfcore_protocol::budget::MAX_DESKTOP_ENCODED_BYTES;
/// Per-chunk payload cap: half the 1 MiB envelope, leaving ample
/// room for QFCT + session headers inside one message.
pub const DESKTOP_CHUNK_DATA_MAX_BYTES: usize =
    qfcore_protocol::budget::DESKTOP_CHUNK_DATA_MAX_BYTES;
pub const MAX_DESKTOP_CHUNKS: usize =
    MAX_DESKTOP_ENCODED_BYTES.div_ceil(DESKTOP_CHUNK_DATA_MAX_BYTES);

/// QFCT desktop codec byte. Codec 1 is lossless XOR-diff + op-RLE.
/// Codec 2 is one H.264 Annex-B access unit per desktop frame.
pub const DESKTOP_CODEC_XOR_RLE: u8 = 1;
pub const DESKTOP_CODEC_H264: u8 = 2;

/// Clipboard content formats: 1 UTF-8 text, 2 PNG image,
/// 3 file list. Unknown values get an explicit
/// `CLIPBOARD_FORMAT_UNSUPPORTED`, never a silent ignore.
pub mod clipboard_format {
    pub const TEXT: u8 = 1;
    pub const IMAGE: u8 = 2;
    pub const FILE_LIST: u8 = 3;
}

/// Hard cap on clipboard text, both directions. Larger content
/// belongs on the file channel as a transfer, not the clipboard
/// (QFCORE-AI-001). Enforced by the agent on read and write and
/// pre-checked by the controller on write; refusal code is
/// `FRAME_TOO_LARGE`.
pub const CLIPBOARD_TEXT_MAX_BYTES: usize = qfcore_protocol::budget::CLIPBOARD_TEXT_MAX_BYTES;

/// Hard cap on clipboard PNG image bytes, both directions.
pub const CLIPBOARD_IMAGE_MAX_BYTES: usize = qfcore_protocol::budget::CLIPBOARD_IMAGE_MAX_BYTES;
/// Hard cap on the encoded clipboard file list, both directions.
pub const CLIPBOARD_FILE_LIST_MAX_BYTES: usize =
    qfcore_protocol::budget::CLIPBOARD_FILE_LIST_MAX_BYTES;
pub const CLIPBOARD_FILE_LIST_MAX_ENTRIES: usize =
    qfcore_protocol::budget::CLIPBOARD_FILE_LIST_MAX_ENTRIES;
pub const CLIPBOARD_FILE_PATH_MAX_BYTES: usize =
    qfcore_protocol::budget::CLIPBOARD_FILE_PATH_MAX_BYTES;

/// PNG signature; format 2 carries PNG only, so a peer cannot
/// smuggle an arbitrary blob past the image gate.
pub const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// Per-format size ceiling; `None` for an unknown format.
pub fn clipboard_format_max_bytes(format: u8) -> Option<usize> {
    match format {
        clipboard_format::TEXT => Some(CLIPBOARD_TEXT_MAX_BYTES),
        clipboard_format::IMAGE => Some(CLIPBOARD_IMAGE_MAX_BYTES),
        clipboard_format::FILE_LIST => Some(CLIPBOARD_FILE_LIST_MAX_BYTES),
        _ => None,
    }
}

/// Validate one clipboard payload (either direction) before it
/// reaches a backend or a caller. `Err(code)` is the wire refusal
/// code: unknown format, oversize, or malformed content — all
/// fail closed, nothing is truncated or partially applied.
pub fn validate_clipboard_payload(format: u8, data: &[u8]) -> Result<(), &'static str> {
    let Some(max) = clipboard_format_max_bytes(format) else {
        return Err("CLIPBOARD_FORMAT_UNSUPPORTED");
    };
    if data.len() > max {
        return Err("FRAME_TOO_LARGE");
    }
    match format {
        clipboard_format::TEXT => {
            std::str::from_utf8(data).map_err(|_| "MALFORMED_FRAME")?;
        }
        clipboard_format::IMAGE => {
            if data.len() < PNG_SIGNATURE.len() || data[..PNG_SIGNATURE.len()] != PNG_SIGNATURE {
                return Err("MALFORMED_FRAME");
            }
        }
        clipboard_format::FILE_LIST => {
            decode_clipboard_file_list(data)?;
        }
        _ => unreachable!("max checked above"),
    }
    Ok(())
}

/// File-list encoding: `count:u32` then per entry
/// `len:u32 || utf8 path`. Paths are clipboard entries only —
/// setting the list never reads, creates or deletes the files.
pub fn encode_clipboard_file_list(paths: &[String]) -> Result<Vec<u8>, &'static str> {
    if paths.len() > CLIPBOARD_FILE_LIST_MAX_ENTRIES {
        return Err("FRAME_TOO_LARGE");
    }
    let mut out = Vec::new();
    out.extend_from_slice(&(paths.len() as u32).to_be_bytes());
    for path in paths {
        validate_clipboard_path(path)?;
        out.extend_from_slice(&(path.len() as u32).to_be_bytes());
        out.extend_from_slice(path.as_bytes());
        if out.len() > CLIPBOARD_FILE_LIST_MAX_BYTES {
            return Err("FRAME_TOO_LARGE");
        }
    }
    Ok(out)
}

pub fn decode_clipboard_file_list(data: &[u8]) -> Result<Vec<String>, &'static str> {
    if data.len() > CLIPBOARD_FILE_LIST_MAX_BYTES || data.len() < 4 {
        return Err(if data.len() > CLIPBOARD_FILE_LIST_MAX_BYTES {
            "FRAME_TOO_LARGE"
        } else {
            "MALFORMED_FRAME"
        });
    }
    let count = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
    if count > CLIPBOARD_FILE_LIST_MAX_ENTRIES {
        return Err("FRAME_TOO_LARGE");
    }
    let mut paths = Vec::with_capacity(count);
    let mut at = 4usize;
    for _ in 0..count {
        if data.len() - at < 4 {
            return Err("MALFORMED_FRAME");
        }
        let len = u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        at += 4;
        if len > CLIPBOARD_FILE_PATH_MAX_BYTES {
            return Err("FRAME_TOO_LARGE");
        }
        if data.len() - at < len {
            return Err("MALFORMED_FRAME");
        }
        let path = std::str::from_utf8(&data[at..at + len]).map_err(|_| "MALFORMED_FRAME")?;
        validate_clipboard_path(path)?;
        paths.push(path.to_string());
        at += len;
    }
    if at != data.len() {
        return Err("MALFORMED_FRAME");
    }
    Ok(paths)
}

fn validate_clipboard_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() || path.len() > CLIPBOARD_FILE_PATH_MAX_BYTES {
        return Err(if path.len() > CLIPBOARD_FILE_PATH_MAX_BYTES {
            "FRAME_TOO_LARGE"
        } else {
            "MALFORMED_FRAME"
        });
    }
    if path.chars().any(|c| c.is_control()) {
        return Err("MALFORMED_FRAME");
    }
    Ok(())
}

/// Audio formats. Only PCM s16le is implemented; Opus is reserved
/// so peers can probe it and get an explicit
/// `AUDIO_FORMAT_UNSUPPORTED`, never a silent ignore (P1-07).
pub mod audio_format {
    pub const PCM_S16LE: u8 = 1;
    pub const OPUS: u8 = 2;
}

/// One audio frame's duration: 20 ms of PCM per AUDIO_FRAME.
pub const AUDIO_FRAME_MS: u32 = 20;
/// Hard cap on one frame's PCM payload. 48 kHz stereo s16le at
/// 20 ms is 3,840 B; the cap leaves headroom for higher rates
/// while bounding a hostile/buggy sender. Oversize is
/// `FRAME_TOO_LARGE`, never truncated audio.
pub const AUDIO_FRAME_MAX_BYTES: usize = qfcore_protocol::budget::AUDIO_FRAME_MAX_BYTES;
/// Supported PCM sample rates (Hz); anything else is
/// `AUDIO_FORMAT_UNSUPPORTED`.
pub const AUDIO_SAMPLE_RATES: [u32; 4] = [8_000, 16_000, 44_100, 48_000];
/// Supported channel counts (mono/stereo).
pub const AUDIO_MAX_CHANNELS: u8 = 2;

/// Negotiated audio stream shape, shared by both ends so the
/// validation rules cannot drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioConfig {
    pub format: u8,
    pub sample_rate: u32,
    pub channels: u8,
}

impl AudioConfig {
    /// `Err(code)` carries the wire refusal code for an
    /// unsupported shape.
    pub fn validate(self) -> Result<Self, &'static str> {
        if self.format != audio_format::PCM_S16LE
            || !AUDIO_SAMPLE_RATES.contains(&self.sample_rate)
            || self.channels == 0
            || self.channels > AUDIO_MAX_CHANNELS
        {
            return Err("AUDIO_FORMAT_UNSUPPORTED");
        }
        if self.frame_bytes() > AUDIO_FRAME_MAX_BYTES {
            return Err("FRAME_TOO_LARGE");
        }
        Ok(self)
    }

    /// PCM bytes in one 20 ms frame of this shape.
    pub const fn frame_bytes(self) -> usize {
        (self.sample_rate as usize * AUDIO_FRAME_MS as usize / 1000) * self.channels as usize * 2
    }
}

/// One decoded AUDIO_FRAME.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioFrame {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub config: AudioConfig,
    pub pcm: Vec<u8>,
}

pub fn write_audio_config(w: &mut Writer, config: AudioConfig) {
    w.u8(config.format);
    w.u32(config.sample_rate);
    w.u8(config.channels);
}

pub fn read_audio_config(r: &mut Reader) -> WireResult<AudioConfig> {
    Ok(AudioConfig {
        format: r.u8()?,
        sample_rate: r.u32()?,
        channels: r.u8()?,
    })
}

/// QFCT decode failure class, mapped to PROTOCOL-v1 §8 semantics.
/// Unknown types/fields and version mismatch are rejected, never
/// defaulted or downgraded (P0-08).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum WireErrorKind {
    /// Structural violation (bad magic, truncation, trailing bytes,
    /// unknown type/capability, bad bool/UTF-8).
    Malformed,
    /// Version byte is not 1: no downgrade path exists.
    IncompatibleVersion,
}

impl WireErrorKind {
    pub const fn protocol_code(self) -> &'static str {
        match self {
            WireErrorKind::Malformed => "MALFORMED_FRAME",
            WireErrorKind::IncompatibleVersion => "INCOMPATIBLE_VERSION",
        }
    }
}

/// QFCT decode failure. Detail strings are log-safe (no payload echo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError {
    pub kind: WireErrorKind,
    pub detail: String,
}

impl WireError {
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            kind: WireErrorKind::Malformed,
            detail: detail.into(),
        }
    }
    pub fn incompatible_version(version: u8) -> Self {
        Self {
            kind: WireErrorKind::IncompatibleVersion,
            detail: format!("unsupported QFCT version {version}"),
        }
    }
    pub const fn protocol_code(&self) -> &'static str {
        self.kind.protocol_code()
    }
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "QFCT decode: {}", self.detail)
    }
}

impl std::error::Error for WireError {}

pub type WireResult<T> = Result<T, WireError>;

/// One device as listed to a controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub online: bool,
    pub busy: bool,
    pub capabilities: Vec<Capability>,
}

/// One remote directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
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
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(u8::from(v))
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn i32(&mut self, v: i32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.u32(v.len() as u32);
        self.0.extend_from_slice(v);
        self
    }
    pub fn fixed(&mut self, v: &[u8]) -> &mut Self {
        self.0.extend_from_slice(v);
        self
    }
    pub fn str(&mut self, v: &str) -> &mut Self {
        self.bytes(v.as_bytes())
    }
    pub fn opt_bytes(&mut self, v: Option<&[u8]>) -> &mut Self {
        match v {
            Some(b) => {
                self.bool(true);
                self.bytes(b)
            }
            None => self.bool(false),
        }
    }
    pub fn capabilities(&mut self, caps: &[Capability]) -> &mut Self {
        self.u32(caps.len() as u32);
        for cap in caps {
            self.u8(capability_to_u8(*cap));
        }
        self
    }
    pub fn displays(&mut self, displays: &[DisplayInfo]) -> &mut Self {
        self.u32(displays.len() as u32);
        for d in displays {
            write_display(self, d);
        }
        self
    }
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

#[derive(Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

/// True for defined QFCT v1 message types (1..=47). Unknown types
/// are rejected at parse, never ignored or forwarded.
pub const fn is_known_type(kind: u8) -> bool {
    kind >= msg::AUTH_REQ && kind <= msg::INPUT_RECEIPT && kind != msg::CHANNEL_HELLO
}

/// Validate tag/type consistency (D-01..D-03): QFCT payloads must
/// ride under tag == type; reserved type 8 and unknown types are
/// terminal; non-QFCT payloads only under reserved tags 100/101.
///
/// On failure returns `(code, detail)` where `code` is the
/// PROTOCOL-v1 §8 wire code (spider audit B3-03): a version
/// mismatch is `INCOMPATIBLE_VERSION`, never collapsed into
/// `MALFORMED_FRAME` by the caller.
pub fn validate_tag_payload(tag: u16, payload: &[u8]) -> Result<(), (&'static str, &'static str)> {
    let is_qfct = payload.len() >= 6 && &payload[0..4] == MAGIC;
    if is_qfct {
        if payload[4] != VERSION {
            return Err(("INCOMPATIBLE_VERSION", "incompatible QFCT version"));
        }
        let kind = payload[5];
        if kind == msg::CHANNEL_HELLO {
            return Err(("MALFORMED_FRAME", "reserved CHANNEL_HELLO type"));
        }
        if !is_known_type(kind) {
            return Err(("MALFORMED_FRAME", "unknown QFCT message type"));
        }
        if tag != u16::from(kind) {
            return Err(("MALFORMED_FRAME", "session tag does not equal QFCT type"));
        }
        return Ok(());
    }
    // Reserved tag space (>=100: handshake 100, relay key 101,
    // server helper 200) carries non-QFCT payloads by design.
    if tag >= TAG_HANDSHAKE_FRAME {
        return Ok(());
    }
    Err(("MALFORMED_FRAME", "non-QFCT payload under QFCT type tag"))
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> WireResult<(u8, Self)> {
        let (kind, reader) = Self::new_unchecked_type(buf)?;
        if !is_known_type(kind) {
            return Err(WireError::new(format!("unknown QFCT message type {kind}")));
        }
        Ok((kind, reader))
    }

    /// Header parse without the known-type gate. Internal only: the
    /// credential-blob framing reuses the header shape with type 0;
    /// peer bytes must go through [`Reader::new`].
    fn new_unchecked_type(buf: &'a [u8]) -> WireResult<(u8, Self)> {
        if buf.len() < 6 || &buf[0..4] != MAGIC {
            return Err(WireError::new("bad QFCT magic"));
        }
        if buf[4] != VERSION {
            return Err(WireError::incompatible_version(buf[4]));
        }
        Ok((buf[5], Reader { buf, pos: 6 }))
    }
    fn take(&mut self, n: usize) -> WireResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.buf.len())
            .ok_or_else(|| WireError::new("truncated QFCT message"))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    pub fn u8(&mut self) -> WireResult<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn bool(&mut self) -> WireResult<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::new("bad bool")),
        }
    }
    pub fn u32(&mut self) -> WireResult<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn i32(&mut self) -> WireResult<i32> {
        Ok(i32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> WireResult<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn bytes(&mut self) -> WireResult<Vec<u8>> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    pub fn fixed<const N: usize>(&mut self) -> WireResult<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    pub fn str(&mut self) -> WireResult<String> {
        String::from_utf8(self.bytes()?).map_err(|_| WireError::new("invalid UTF-8 string"))
    }
    pub fn opt_bytes(&mut self) -> WireResult<Option<Vec<u8>>> {
        if self.bool()? {
            Ok(Some(self.bytes()?))
        } else {
            Ok(None)
        }
    }
    pub fn capabilities(&mut self) -> WireResult<Vec<Capability>> {
        let n = self.u32()?;
        if n > 16 {
            return Err(WireError::new("too many capabilities"));
        }
        let mut out = Vec::with_capacity(n as usize);
        for _ in 0..n {
            out.push(capability_from_u8(self.u8()?)?);
        }
        Ok(out)
    }
    pub fn displays(&mut self) -> WireResult<Vec<DisplayInfo>> {
        let n = self.u32()?;
        if n > 64 {
            return Err(WireError::new("too many displays"));
        }
        let mut out = Vec::with_capacity(n as usize);
        for _ in 0..n {
            out.push(read_display(self)?);
        }
        Ok(out)
    }
    pub fn finish(self) -> WireResult<()> {
        self.finish_ref()
    }
    /// Borrowing form of [`Reader::finish`] for decoders that
    /// receive `&mut Reader`.
    pub fn finish_ref(&self) -> WireResult<()> {
        if self.pos != self.buf.len() {
            return Err(WireError::new("trailing bytes in QFCT message"));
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
        Capability::AudioListen => 9,
    }
}

pub fn capability_from_u8(v: u8) -> WireResult<Capability> {
    Ok(match v {
        1 => Capability::ViewDesktop,
        2 => Capability::InputKeyboard,
        3 => Capability::InputPointer,
        4 => Capability::ClipboardRead,
        5 => Capability::ClipboardWrite,
        6 => Capability::FileRead,
        7 => Capability::FileWrite,
        // 8 = automation.execute: representable so semantic layers can
        // reject it as UNAUTHORIZED / forbidden (never grantable in v1);
        // rejecting here would misreport it as a malformed frame.
        8 => Capability::AutomationExecute,
        9 => Capability::AudioListen,
        _ => return Err(WireError::new(format!("unknown capability {v}"))),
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
    w.capabilities(&p.capabilities);
    w.u64(p.issued_at_ms);
    w.u64(p.not_before_ms);
    w.u64(p.expires_at_ms);
    w.fixed(&p.credential_id);
    w.bytes(issued.sign1_bytes());
}

pub fn read_credential(r: &mut Reader) -> WireResult<IssuedAuthorization> {
    let issuer = r.str()?;
    let kid = r.str()?;
    let account_id = r.str()?;
    let device_id = r.str()?;
    let session_id = r.fixed::<16>()?;
    let generation = r.u64()?;
    let capabilities = r.capabilities()?;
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

/// Credential as a self-contained blob (for `opt_bytes` fields).
pub fn credential_to_bytes(issued: &IssuedAuthorization) -> Vec<u8> {
    let mut w = Writer::new(0);
    write_credential(&mut w, issued);
    w.finish()[6..].to_vec()
}

pub fn credential_from_bytes(bytes: &[u8]) -> WireResult<IssuedAuthorization> {
    let mut framed = Vec::with_capacity(6 + bytes.len());
    framed.extend_from_slice(MAGIC);
    framed.push(VERSION);
    framed.push(0);
    framed.extend_from_slice(bytes);
    let (_, mut r) = Reader::new_unchecked_type(&framed)?;
    let issued = read_credential(&mut r)?;
    r.finish()?;
    Ok(issued)
}

/// AUTH_REQ body. `account_token` is `None` on legacy frames that
/// end after the credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequest {
    pub account_id: String,
    pub credential: Option<Vec<u8>>,
    pub account_token: Option<String>,
}

/// Hex form of an account-authority token: at most 16 KiB of
/// decoded claims||signature.
const ACCOUNT_TOKEN_HEX_MAX: usize = 32 * 1024;

/// Encode AUTH_REQ. `account_token: None` omits the extension so
/// the bytes match the legacy `{account_id, credential}` shape.
/// A present token is `true || utf-8 string`.
pub fn write_auth_req(
    account_id: &str,
    credential: Option<&[u8]>,
    account_token: Option<&str>,
) -> Vec<u8> {
    let mut w = Writer::new(msg::AUTH_REQ);
    w.str(account_id);
    w.opt_bytes(credential);
    if let Some(token) = account_token {
        w.bool(true);
        w.str(token);
    }
    w.finish()
}

/// Decode AUTH_REQ. Legacy frames yield `account_token: None`.
/// An explicit empty token, or one past [`ACCOUNT_TOKEN_HEX_MAX`],
/// is malformed rather than treated as absent.
pub fn read_auth_req(r: &mut Reader) -> WireResult<AuthRequest> {
    let account_id = r.str()?;
    let credential = r.opt_bytes()?;
    let account_token = if r.pos == r.buf.len() {
        None
    } else if r.bool()? {
        let token = r.str()?;
        if token.is_empty() || token.len() > ACCOUNT_TOKEN_HEX_MAX {
            return Err(WireError::new("account token length"));
        }
        Some(token)
    } else {
        None
    };
    r.finish_ref()?;
    Ok(AuthRequest {
        account_id,
        credential,
        account_token,
    })
}

pub fn write_device(w: &mut Writer, d: &DeviceInfo) {
    w.str(&d.id);
    w.str(&d.name);
    w.str(&d.platform);
    w.bool(d.online);
    w.bool(d.busy);
    w.capabilities(&d.capabilities);
}

pub fn read_device(r: &mut Reader) -> WireResult<DeviceInfo> {
    Ok(DeviceInfo {
        id: r.str()?,
        name: r.str()?,
        platform: r.str()?,
        online: r.bool()?,
        busy: r.bool()?,
        capabilities: r.capabilities()?,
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

pub fn read_display(r: &mut Reader) -> WireResult<DisplayInfo> {
    Ok(DisplayInfo {
        id: DisplayId(r.u32()?),
        origin_x: r.i32()?,
        origin_y: r.i32()?,
        width_px: r.u32()?,
        height_px: r.u32()?,
        scale: Scale::new(r.u32()?, r.u32()?).map_err(|e| WireError::new(e.as_str()))?,
    })
}

pub fn write_entry(w: &mut Writer, e: &RemoteEntry) {
    w.str(&e.name);
    w.bool(e.is_dir);
    w.u64(e.size);
}

pub fn read_entry(r: &mut Reader) -> WireResult<RemoteEntry> {
    Ok(RemoteEntry {
        name: r.str()?,
        is_dir: r.bool()?,
        size: r.u64()?,
    })
}

/// One decoded ERROR frame, correlation fields included (B-16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorFrame {
    pub code: String,
    pub detail: String,
    pub retryable: bool,
    /// Sender-generated correlation id (PROTOCOL-v1 §8: error
    /// frames must carry trace_id). `None` only from pre-B-16
    /// peers that omit the appended fields.
    pub trace_id: Option<String>,
    /// Session the error belongs to, when the sender knows it.
    pub session_id: Option<[u8; 16]>,
    /// Generation of that session, when known. `None` from
    /// pre-binding peers (field appended after session_id).
    pub generation: Option<u64>,
}

impl ErrorFrame {
    /// True when this error is bound to a different
    /// session/generation than `current` and must not be
    /// attributed to it. Unbound (legacy) frames match anything:
    /// they carry no evidence either way.
    pub fn bound_elsewhere(&self, current: Option<([u8; 16], u64)>) -> bool {
        binding_elsewhere(self.session_id, self.generation, current)
    }
}

/// Shared A-10 binding check: a notice/error carrying a
/// session_id (and optionally generation) that differs from the
/// receiver's current session belongs to a dead session and must
/// not act on the current one. Absent fields (legacy peers)
/// cannot prove otherwise and are treated as matching.
pub fn binding_elsewhere(
    session_id: Option<[u8; 16]>,
    generation: Option<u64>,
    current: Option<([u8; 16], u64)>,
) -> bool {
    match (session_id, current) {
        (Some(sid), Some((cur_sid, cur_gen))) => {
            sid != cur_sid || generation.is_some_and(|g| g != cur_gen)
        }
        _ => false,
    }
}

/// One decoded SESSION_CLOSED notice (A-10 binding fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionClosed {
    pub reason: String,
    pub session_id: Option<[u8; 16]>,
    pub generation: Option<u64>,
}

impl SessionClosed {
    pub fn bound_elsewhere(&self, current: Option<([u8; 16], u64)>) -> bool {
        binding_elsewhere(self.session_id, self.generation, current)
    }
}

/// Close a single known generation. The reason remains the first
/// field for compatibility with peers that only understood the reason.
pub fn session_close_message(reason: &str, session_id: [u8; 16], generation: u64) -> Vec<u8> {
    close_message(
        msg::SESSION_CLOSE,
        reason,
        Some(session_id),
        Some(generation),
    )
}

/// Only the historic reason-only body or a full binding is accepted.
/// Truncated or partial new messages must never become a legacy close.
pub fn read_session_close(r: &mut Reader) -> WireResult<SessionClosed> {
    let mut check = r.clone();
    check.str()?;
    let legacy = check.pos == check.buf.len();
    let request = read_session_closed(r)?;
    if !legacy && (request.session_id.is_none() || request.generation.is_none()) {
        return Err(WireError::new("incomplete close binding"));
    }
    Ok(request)
}

/// Encode SESSION_CLOSED with session binding. Pass `None`
/// only when the sender genuinely does not know the session
/// (legacy shape); servers that know it must bind it so a stale
/// notice queued ahead of a new session cannot kill that session.
pub fn session_closed_message(
    reason: &str,
    session_id: Option<[u8; 16]>,
    generation: Option<u64>,
) -> Vec<u8> {
    close_message(msg::SESSION_CLOSED, reason, session_id, generation)
}

fn close_message(
    kind: u8,
    reason: &str,
    session_id: Option<[u8; 16]>,
    generation: Option<u64>,
) -> Vec<u8> {
    let mut w = Writer::new(kind);
    w.str(reason);
    w.opt_bytes(session_id.as_ref().map(|s| &s[..]));
    match generation {
        Some(g) => {
            w.bool(true);
            w.u64(g);
        }
        None => {
            w.bool(false);
        }
    }
    w.finish()
}

/// Decode a SESSION_CLOSED body. Legacy `{reason}`-only frames
/// decode with `None` binding; trailing garbage is malformed.
pub fn read_session_closed(r: &mut Reader) -> WireResult<SessionClosed> {
    let reason = r.str()?;
    let (session_id, generation) = if r.pos == r.buf.len() {
        (None, None)
    } else {
        let session_id = r
            .opt_bytes()?
            .map(|b| {
                <[u8; 16]>::try_from(b.as_slice())
                    .map_err(|_| WireError::new("session_id must be 16 bytes"))
            })
            .transpose()?;
        let generation = if r.pos == r.buf.len() {
            None
        } else if r.bool()? {
            Some(r.u64()?)
        } else {
            None
        };
        (session_id, generation)
    };
    r.finish_ref()?;
    Ok(SessionClosed {
        reason,
        session_id,
        generation,
    })
}

static ERROR_TRACE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Fresh trace id for an outgoing ERROR frame. Monotonic per
/// process; uniqueness across processes comes from pairing it
/// with the session id / connection in logs.
pub fn next_error_trace_id() -> String {
    let n = ERROR_TRACE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("err-{n}")
}

/// Encode an ERROR frame with correlation ids. The code is
/// contained to the registry (B-13: an unregistered/internal code
/// or the proto sentinel never goes on the wire as-is), the
/// detail is sanitized (B-11: no paths/OS strings), and
/// `retryable` is derived from the single registry table
/// (spider audit B-03) — callers cannot supply a flag that
/// disagrees with the receiver's recomputation.
pub fn error_message_with_correlation(
    code: &str,
    detail: &str,
    trace_id: Option<&str>,
    session_id: Option<[u8; 16]>,
) -> Vec<u8> {
    error_message_with_binding(code, detail, trace_id, session_id, None)
}

/// Encode an ERROR frame bound to a session generation (A-10).
/// The generation field is appended after session_id, so
/// pre-binding peers that stop after session_id... cannot parse
/// it — receivers must use [`read_error_frame`], which accepts
/// every historical shape. Same containment/sanitization/
/// retryable rules as [`error_message_with_correlation`].
pub fn error_message_with_binding(
    code: &str,
    detail: &str,
    trace_id: Option<&str>,
    session_id: Option<[u8; 16]>,
    generation: Option<u64>,
) -> Vec<u8> {
    let code = qfcore_protocol::contract::contain_wire_error_code(code);
    let detail = qfcore_protocol::contract::sanitize_wire_error_detail(detail);
    let mut w = Writer::new(msg::ERROR);
    w.str(code);
    w.str(&detail);
    w.bool(qfcore_protocol::contract::wire_error_retryable(code).unwrap_or(false));
    w.opt_bytes(trace_id.map(|t| t.as_bytes()));
    w.opt_bytes(session_id.as_ref().map(|s| &s[..]));
    match generation {
        Some(g) => {
            w.bool(true);
            w.u64(g);
        }
        None => {
            w.bool(false);
        }
    }
    w.finish()
}

/// Encode an ERROR frame with a fresh trace id and no session id.
/// Prefer [`error_message_with_correlation`] when the session is
/// known (PROTOCOL-v1 §8).
pub fn error_message(code: &str, detail: &str) -> Vec<u8> {
    error_message_with_correlation(code, detail, Some(&next_error_trace_id()), None)
}

/// Decode an ERROR body including correlation fields. Frames from
/// pre-B-16 peers (no appended fields) decode with `None`
/// correlation; trailing garbage after the correlation fields is
/// a malformed frame.
pub fn read_error_frame(r: &mut Reader) -> WireResult<ErrorFrame> {
    let code = r.str()?;
    let detail = r.str()?;
    let retryable = r.bool()?;
    let (trace_id, session_id, generation) = if r.pos == r.buf.len() {
        (None, None, None)
    } else {
        let trace_id = r
            .opt_bytes()?
            .map(|b| String::from_utf8(b).map_err(|_| WireError::new("invalid UTF-8 trace_id")))
            .transpose()?;
        let session_id = r
            .opt_bytes()?
            .map(|b| {
                <[u8; 16]>::try_from(b.as_slice())
                    .map_err(|_| WireError::new("session_id must be 16 bytes"))
            })
            .transpose()?;
        // A-10: generation appended after session_id; absent in
        // pre-binding frames.
        let generation = if r.pos == r.buf.len() {
            None
        } else if r.bool()? {
            Some(r.u64()?)
        } else {
            None
        };
        (trace_id, session_id, generation)
    };
    r.finish_ref()?;
    Ok(ErrorFrame {
        code,
        detail,
        retryable,
        trace_id,
        session_id,
        generation,
    })
}

/// Decode an ERROR body into `(code, detail, retryable)`.
/// Correlation fields, when present, are consumed and dropped;
/// use [`read_error_frame`] to keep them.
pub fn read_error(r: &mut Reader) -> WireResult<(String, String, bool)> {
    let frame = read_error_frame(r)?;
    Ok((frame.code, frame.detail, frame.retryable))
}

/// The QFCT type number of an encoded message, if it is one. Relays
/// use this to sanity-check tag/type agreement without full parsing.
pub fn message_type(payload: &[u8]) -> Option<u8> {
    if payload.len() >= 6
        && &payload[0..4] == MAGIC
        && payload[4] == VERSION
        && is_known_type(payload[5])
    {
        Some(payload[5])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_message_retryable_comes_from_registry() {
        // B-03: no caller-supplied flag; registry decides.
        for (code, expected) in [
            ("FRAME_TIMEOUT", true),
            ("POLICY_DENIED", false),
            // B-13: unregistered code contained, never echoed.
            ("POLICY_DENIED", false),
        ] {
            let bytes = error_message(code, "detail");
            let (kind, mut r) = Reader::new(&bytes).unwrap();
            assert_eq!(kind, msg::ERROR);
            assert_eq!(
                read_error(&mut r).unwrap(),
                (code.to_string(), "detail".to_string(), expected)
            );
            r.finish().unwrap();
        }
    }

    #[test]
    fn error_frame_carries_correlation_and_redacts_detail() {
        // B-11/B-13/B-16: sentinel contained as INTERNAL_ERROR,
        // path detail redacted, trace_id + session_id present;
        // pre-B-16 frames without correlation still decode.
        let bytes = error_message_with_correlation(
            "ERROR_CODE_UNSPECIFIED",
            "open /home/user/secret.txt failed",
            Some("err-42"),
            Some([7u8; 16]),
        );
        let (kind, mut r) = Reader::new(&bytes).unwrap();
        assert_eq!(kind, msg::ERROR);
        let frame = read_error_frame(&mut r).unwrap();
        assert_eq!(frame.code, "INTERNAL_ERROR");
        assert_eq!(frame.detail, "detail redacted");
        assert!(!frame.retryable);
        assert_eq!(frame.trace_id.as_deref(), Some("err-42"));
        assert_eq!(frame.session_id, Some([7u8; 16]));

        let mut w = Writer::new(msg::ERROR);
        w.str("POLICY_DENIED");
        w.str("nope");
        w.bool(false);
        let legacy = w.finish();
        let (_, mut r) = Reader::new(&legacy).unwrap();
        let frame = read_error_frame(&mut r).unwrap();
        assert_eq!(frame.trace_id, None);
        assert_eq!(frame.session_id, None);
        assert_eq!(frame.generation, None);
    }

    #[test]
    fn binding_fields_round_trip_and_legacy_readable() {
        // A-10: ERROR + SESSION_CLOSED carry session_id+generation;
        // every historical shape still decodes; a bound notice
        // for a dead session/generation is elsewhere, legacy
        // unbound is not.
        let bytes = error_message_with_binding(
            "POLICY_DENIED",
            "nope",
            Some("err-1"),
            Some([3u8; 16]),
            Some(7),
        );
        let (_, mut r) = Reader::new(&bytes).unwrap();
        let frame = read_error_frame(&mut r).unwrap();
        assert_eq!(frame.session_id, Some([3u8; 16]));
        assert_eq!(frame.generation, Some(7));
        assert!(!frame.bound_elsewhere(Some(([3u8; 16], 7))));
        assert!(frame.bound_elsewhere(Some(([3u8; 16], 8))));
        assert!(frame.bound_elsewhere(Some(([4u8; 16], 7))));

        // Pre-binding ERROR (correlation, no generation).
        let mut w = Writer::new(msg::ERROR);
        w.str("POLICY_DENIED");
        w.str("nope");
        w.bool(false);
        w.opt_bytes(Some(b"err-0"));
        w.opt_bytes(Some(&[3u8; 16]));
        let legacy = w.finish();
        let (_, mut r) = Reader::new(&legacy).unwrap();
        let frame = read_error_frame(&mut r).unwrap();
        assert_eq!(frame.session_id, Some([3u8; 16]));
        assert_eq!(frame.generation, None);

        let bytes = session_closed_message("revoked", Some([3u8; 16]), Some(7));
        let (kind, mut r) = Reader::new(&bytes).unwrap();
        assert_eq!(kind, msg::SESSION_CLOSED);
        let notice = read_session_closed(&mut r).unwrap();
        assert_eq!(notice.reason, "revoked");
        assert!(!notice.bound_elsewhere(Some(([3u8; 16], 7))));
        assert!(notice.bound_elsewhere(Some(([3u8; 16], 8))));

        // Legacy {reason}-only SESSION_CLOSED.
        let mut w = Writer::new(msg::SESSION_CLOSED);
        w.str("closed");
        let legacy = w.finish();
        let (_, mut r) = Reader::new(&legacy).unwrap();
        let notice = read_session_closed(&mut r).unwrap();
        assert_eq!(notice.session_id, None);
        assert!(!notice.bound_elsewhere(Some(([3u8; 16], 7))));
    }

    #[test]
    fn register_and_offer_round_trip() {
        let mut w = Writer::new(msg::REGISTER_REQ);
        w.str("dev-1")
            .str("PC")
            .str("windows")
            .capabilities(&[Capability::ViewDesktop, Capability::FileRead])
            .bytes(&[7u8; 65]);
        let bytes = w.finish();
        assert_eq!(message_type(&bytes), Some(msg::REGISTER_REQ));
        let (kind, mut r) = Reader::new(&bytes).unwrap();
        assert_eq!(kind, msg::REGISTER_REQ);
        assert_eq!(r.str().unwrap(), "dev-1");
        assert_eq!(r.str().unwrap(), "PC");
        assert_eq!(r.str().unwrap(), "windows");
        assert_eq!(
            r.capabilities().unwrap(),
            vec![Capability::ViewDesktop, Capability::FileRead]
        );
        assert_eq!(r.bytes().unwrap(), vec![7u8; 65]);
        r.finish().unwrap();
    }

    #[test]
    fn automation_execute_decodes_for_semantic_rejection() {
        // Capability 8 must round-trip so the authorization layer can
        // reject it as UNAUTHORIZED; only truly unknown values are
        // malformed. It is never grantable.
        let mut w = Writer::new(msg::OPEN_REQ);
        w.str("dev-1")
            .capabilities(&[Capability::AutomationExecute]);
        let bytes = w.finish();
        let (_, mut r) = Reader::new(&bytes).unwrap();
        let _ = r.str().unwrap();
        let caps = r.capabilities().unwrap();
        assert_eq!(caps, vec![Capability::AutomationExecute]);
        assert!(!caps[0].is_grantable_in_v1());
        r.finish().unwrap();

        let mut w = Writer::new(msg::OPEN_REQ);
        w.str("dev-1").u32(1).u8(10); // unknown capability
        let bytes = w.finish();
        let (_, mut r) = Reader::new(&bytes).unwrap();
        let _ = r.str().unwrap();
        assert!(r.capabilities().is_err());
        assert!(Reader::new(b"XXXX\x01\x01").is_err());
        assert!(Reader::new(b"QFCT\x02\x01").is_err());
    }

    #[test]
    fn tag_must_equal_type_and_reserved_type_rejected() {
        let mut w = Writer::new(msg::HEARTBEAT);
        w.u64(1);
        let bytes = w.finish();
        assert!(validate_tag_payload(u16::from(msg::HEARTBEAT), &bytes).is_ok());
        assert!(validate_tag_payload(u16::from(msg::ERROR), &bytes).is_err());
        assert!(validate_tag_payload(TAG_HANDSHAKE_FRAME, &bytes).is_err());
        assert!(validate_tag_payload(TAG_HANDSHAKE_FRAME, b"envelope").is_ok());
        assert!(validate_tag_payload(9, b"raw").is_err());
        assert!(validate_tag_payload(200, b"helper").is_ok());
        // B3-03: version mismatch returns INCOMPATIBLE_VERSION,
        // other tag violations MALFORMED_FRAME.
        let mut v2 = Writer::new(msg::HEARTBEAT).finish();
        v2[4] = VERSION + 1;
        assert_eq!(
            validate_tag_payload(u16::from(msg::HEARTBEAT), &v2)
                .expect_err("version")
                .0,
            "INCOMPATIBLE_VERSION"
        );
        assert_eq!(
            validate_tag_payload(u16::from(msg::ERROR), &bytes)
                .expect_err("tag mismatch")
                .0,
            "MALFORMED_FRAME"
        );
        let reserved = Writer::new(msg::CHANNEL_HELLO).finish();
        assert!(validate_tag_payload(8, &reserved).is_err());
        assert!(Reader::new(&reserved).is_err());
        assert!(!is_known_type(msg::CHANNEL_HELLO));
    }

    #[test]
    fn unknown_type_and_version_rejected_never_downgraded() {
        // Unknown type byte: malformed, not ignored/forwarded.
        let err = Reader::new(b"QFCT\x01\x63").err().expect("unknown type");
        assert_eq!(err.protocol_code(), "MALFORMED_FRAME");
        assert_eq!(message_type(b"QFCT\x01\x63"), None);
        // Version mismatch: incompatible, no downgrade path.
        let err = Reader::new(b"QFCT\x02\x01").err().expect("version");
        assert_eq!(err.protocol_code(), "INCOMPATIBLE_VERSION");
        assert_eq!(err.kind, WireErrorKind::IncompatibleVersion);
        // Truncated field and trailing bytes stay malformed.
        let mut w = Writer::new(msg::HEARTBEAT);
        w.u64(1);
        let mut bytes = w.finish();
        bytes.truncate(bytes.len() - 1);
        let (_, mut r) = Reader::new(&bytes).unwrap();
        assert_eq!(
            r.u64().expect_err("truncated").protocol_code(),
            "MALFORMED_FRAME"
        );
        let mut w = Writer::new(msg::HEARTBEAT);
        w.u64(1).u8(9);
        let bytes = w.finish();
        let (_, mut r) = Reader::new(&bytes).unwrap();
        r.u64().unwrap();
        assert!(r.finish().is_err(), "trailing unknown field rejected");
        // Oversize declared string length cannot over-read.
        let mut w = Writer::new(msg::AUTH_REQ);
        w.u32(u32::MAX);
        let bytes = w.finish();
        let (_, mut r) = Reader::new(&bytes).unwrap();
        assert!(r.str().is_err());
    }

    #[test]
    fn auth_req_token_round_trip_and_legacy_shape() {
        let legacy = write_auth_req("alice", None, None);
        let (kind, mut r) = Reader::new(&legacy).unwrap();
        assert_eq!(kind, msg::AUTH_REQ);
        let req = read_auth_req(&mut r).unwrap();
        assert_eq!(req.account_id, "alice");
        assert!(req.credential.is_none());
        assert!(req.account_token.is_none());

        let with_token = write_auth_req("alice", None, Some("abcd"));
        let (kind, mut r) = Reader::new(&with_token).unwrap();
        assert_eq!(kind, msg::AUTH_REQ);
        let req = read_auth_req(&mut r).unwrap();
        assert_eq!(req.account_token.as_deref(), Some("abcd"));

        // Explicit empty token is not "absent" (that would fall
        // back to a self-reported account).
        let mut w = Writer::new(msg::AUTH_REQ);
        w.str("alice");
        w.opt_bytes(None);
        w.bool(true);
        w.str("");
        let empty = w.finish();
        let (_, mut r) = Reader::new(&empty).unwrap();
        assert!(read_auth_req(&mut r).is_err());

        let mut bytes = with_token;
        bytes.push(0);
        let (_, mut r) = Reader::new(&bytes).unwrap();
        assert!(read_auth_req(&mut r).is_err());
    }
}

#[cfg(test)]
mod close_request_tests {
    use super::*;
    #[test]
    fn close_accepts_only_exact_binding_or_legacy_reason() {
        let bytes = session_close_message("lease_expired", [7; 16], 4);
        let (kind, mut r) = Reader::new(&bytes).unwrap();
        assert_eq!(kind, msg::SESSION_CLOSE);
        let close = read_session_close(&mut r).unwrap();
        assert_eq!(close.session_id, Some([7; 16]));
        assert_eq!(close.generation, Some(4));
        let mut old = Writer::new(msg::SESSION_CLOSE);
        old.str("lease_expired");
        let old = old.finish();
        let (_, mut r) = Reader::new(&old).unwrap();
        assert!(read_session_close(&mut r).unwrap().session_id.is_none());
        for end in old.len() + 1..bytes.len() {
            let (_, mut short) = Reader::new(&bytes[..end]).unwrap();
            assert!(read_session_close(&mut short).is_err(), "accepted {end}");
        }
        for msg in [
            close_message(msg::SESSION_CLOSE, "closed", None, Some(3)),
            close_message(msg::SESSION_CLOSE, "closed", Some([8; 16]), None),
            [bytes, vec![0]].concat(),
        ] {
            let (_, mut r) = Reader::new(&msg).unwrap();
            assert!(read_session_close(&mut r).is_err());
        }
    }
}
