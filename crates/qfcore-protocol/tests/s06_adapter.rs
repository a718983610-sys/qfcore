//! Sprint 06 — file-transfer transport adapter (`file_adapter.rs`).
//!
//! Every test drives REAL wire frames built by the adapter's own
//! send methods into a REAL `Session` (InputReady + synthetic
//! authorization snapshot) on the receive side. The two adapter
//! ends share one `Session` object, exactly like the two ends of
//! one real session share one `session_id`.
//!
//! Negative tests assert the three-part contract every time: the
//! wire code, whether the session closed, and that the receiver /
//! sender state (confirmed bitmap, manifest) is unchanged.
//!
//! `frame_seq` overflow cannot be driven through the public API
//! (it would take 2^64 control frames); the overflow boundary is
//! covered by the pure-derivation unit test in `file_adapter.rs`
//! (`next_file_frame_seq(Some(u64::MAX)) == None`) and asserted
//! again here through that same public function — see
//! `s06_adapter_frame_seq_overflow_is_a_derivation_boundary`.

use prost::Message;
use qfcore_protocol::file_adapter::{
    next_file_frame_seq, FileAdapterError, FileMessageKind, FileReceiveOutcome,
    FileTransferAdapter, KIND_CHUNK,
};
use qfcore_protocol::file_transfer::{
    chunk_data, ConfirmedBitmap, Manifest, ManifestHeader, ManifestPage,
};
use qfcore_protocol::proto::{
    decode_trusted_frame, encode_frame, Control, Envelope, ProtoInputType, ProtoMessageType,
    TrustedInner,
};
use qfcore_protocol::resume::ChunkAckBatch;
use qfcore_protocol::{
    Action, AuthorizationSnapshot, Capability, Session, SessionEvent, SessionState, TimeoutKind,
    IDLE_TIMEOUT_MS,
};
use std::sync::atomic::{AtomicU64, Ordering};

/// Fresh nonce per call: a process-wide counter as a 128-bit
/// big-endian value. Deterministic, unique per call, never reused
/// inside one test process — the same property production gets
/// from `Nonce128::try_random()`.
static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn nonce() -> [u8; 16] {
    let n = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    (n as u128).to_be_bytes()
}

fn pattern_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + 7) % 256) as u8).collect()
}

fn make_manifest(id: [u8; 16], name: &str, data: &[u8]) -> Manifest {
    let (file_sha256, chunks) = chunk_data(data);
    Manifest::new(id, name, data.len() as u64, file_sha256, chunks).unwrap()
}

fn full_authorization(session_id: [u8; 16], generation: u64) -> AuthorizationSnapshot {
    AuthorizationSnapshot::synthetic(
        "acct-1",
        "dev-1",
        session_id,
        generation,
        &[
            Capability::ViewDesktop,
            Capability::FileRead,
            Capability::FileWrite,
        ],
        [1u8; 16],
        0,
        120_000,
    )
    .unwrap()
}

fn view_only_authorization(session_id: [u8; 16], generation: u64) -> AuthorizationSnapshot {
    AuthorizationSnapshot::synthetic(
        "acct-1",
        "dev-1",
        session_id,
        generation,
        &[Capability::ViewDesktop],
        [1u8; 16],
        0,
        120_000,
    )
    .unwrap()
}

fn drive_to_input_ready(session: &mut Session) {
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
    ] {
        session.apply(event).unwrap();
    }
    assert_eq!(session.state(), SessionState::InputReady);
}

/// A session at `InputReady` with full file capabilities.
fn input_ready_session() -> Session {
    let mut session = Session::new();
    let session_id = session.session_id();
    session.attach_authorization(full_authorization(session_id, 1));
    drive_to_input_ready(&mut session);
    session
}

/// A session at `InputReady` with a view-only snapshot.
fn view_only_session() -> Session {
    let mut session = Session::new();
    let session_id = session.session_id();
    session.attach_authorization(view_only_authorization(session_id, 1));
    drive_to_input_ready(&mut session);
    session
}

/// A session at `InputReady` with NO authorization snapshot.
fn unauthenticated_session() -> Session {
    let mut session = Session::new();
    drive_to_input_ready(&mut session);
    assert!(!session.has_authorization());
    session
}

/// Move an `InputReady` session through transport loss and a
/// successful re-authentication to `InputReady` at generation + 1.
fn recover_session(session: &mut Session) {
    let generation = session.generation();
    session.apply(SessionEvent::TransportLostDetected).unwrap();
    session
        .apply(SessionEvent::ReauthenticationStarted)
        .unwrap();
    assert_eq!(
        session.apply(SessionEvent::ReauthenticationSucceeded),
        Ok(SessionState::Authorized)
    );
    assert_eq!(session.generation(), generation + 1);
    assert!(!session.has_authorization());
    let session_id = session.session_id();
    session.attach_authorization(full_authorization(session_id, session.generation()));
    for event in [
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
    ] {
        session.apply(event).unwrap();
    }
    assert_eq!(session.state(), SessionState::InputReady);
}

/// Build a raw file frame directly (no adapter checks): the tool
/// for negative tests that must put an illegal value on the wire.
#[allow(clippy::too_many_arguments)]
fn raw_file_frame(
    session_id: [u8; 16],
    generation: u64,
    control_generation: u64,
    frame_seq: u64,
    envelope_input_seq: u64,
    control_input_seq: u64,
    request_id: Vec<u8>,
    kind: u8,
    body: &[u8],
) -> Vec<u8> {
    let mut parameters = Vec::with_capacity(1 + body.len());
    parameters.push(kind);
    parameters.extend_from_slice(body);
    raw_file_frame_raw(
        &session_id,
        generation,
        control_generation,
        frame_seq,
        envelope_input_seq,
        control_input_seq,
        request_id,
        parameters,
    )
}

/// Like `raw_file_frame` but with an arbitrary-length session id
/// (for the under-16-bytes case) and arbitrary `parameters` bytes
/// (for the empty-parameters case).
#[allow(clippy::too_many_arguments)]
fn raw_file_frame_raw(
    session_id: &[u8],
    generation: u64,
    control_generation: u64,
    frame_seq: u64,
    envelope_input_seq: u64,
    control_input_seq: u64,
    request_id: Vec<u8>,
    parameters: Vec<u8>,
) -> Vec<u8> {
    let control = Control {
        input_type: ProtoInputType::FileOperation as i32,
        input_seq: control_input_seq,
        parameters,
        authorization_context_ref: session_id.to_vec(),
        generation: control_generation,
    };
    let envelope = Envelope {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        message_type: ProtoMessageType::Control as i32,
        request_id,
        session_id: session_id.to_vec(),
        generation,
        frame_seq,
        input_seq: envelope_input_seq,
        payload: control.encode_to_vec(),
    };
    encode_frame(&envelope)
}

/// Build a v2 body for the three bound kinds
/// (`ChunkAckBatch` / `AckRequest` / `ResumeResponse`):
/// this transfer's 16-byte id + the encoded remainder. Used
/// wherever a test must put a hand-built body on the wire.
fn v2_body(transfer_id: [u8; 16], rest: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(16 + rest.len());
    body.extend_from_slice(&transfer_id);
    body.extend_from_slice(rest);
    body
}

/// Rebuild an adapter-built wire frame after mutating its decoded
/// Envelope / Control. Used for tamper tests.
fn rebuild_wire(wire: &[u8], mutate: impl FnOnce(&mut Envelope, &mut Control)) -> Vec<u8> {
    let frame = decode_trusted_frame(wire).expect("adapter frame must decode");
    let TrustedInner::Control(mut control) = frame.inner else {
        panic!("adapter frame must carry a Control inner message");
    };
    let mut envelope = frame.envelope;
    mutate(&mut envelope, &mut control);
    envelope.payload = control.encode_to_vec();
    encode_frame(&envelope)
}

/// Decode an adapter-built chunk frame and return its chunk index.
fn decode_chunk_index(wire: &[u8]) -> u32 {
    let frame = decode_trusted_frame(wire).expect("chunk frame must decode");
    let TrustedInner::Control(control) = frame.inner else {
        panic!("chunk frame must carry a Control inner message");
    };
    assert_eq!(control.parameters[0], KIND_CHUNK);
    u32::from_be_bytes(
        control.parameters[17..21]
            .try_into()
            .expect("chunk body index field"),
    )
}

struct PumpStats {
    chunks_sent: usize,
    ack_requests: usize,
    ack_batches_applied: usize,
    flushed_batches: Vec<ChunkAckBatch>,
}

/// Drive a transfer to completion the way a real sender would:
/// send the next unconfirmed chunk; when the sender re-offers a
/// chunk it already sent (its confirmed bitmap lags the receiver),
/// issue an `AckRequest` instead and drain the flushed batches.
/// Returns when the sender knows every chunk confirmed.
fn pump_to_complete(
    session: &mut Session,
    sender: &mut FileTransferAdapter,
    receiver: &mut FileTransferAdapter,
) -> PumpStats {
    let mut stats = PumpStats {
        chunks_sent: 0,
        ack_requests: 0,
        ack_batches_applied: 0,
        flushed_batches: Vec::new(),
    };
    let mut sent: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for _ in 0..100_000 {
        if sender.sender_complete() {
            return stats;
        }
        let Some(frame) = sender
            .next_chunk_frame(session, nonce())
            .expect("chunk frame builds")
        else {
            // No unconfirmed chunk left from the sender's view.
            return stats;
        };
        let index = decode_chunk_index(&frame);
        if sent.contains(&index) {
            // Re-offer: the sender's bitmap lags the receiver.
            // Ask for the pending acks instead of re-sending.
            let request = sender
                .ack_request_frame(session, nonce())
                .expect("ack request builds");
            match receiver
                .receive_wire_frame(session, &request)
                .expect("ack request accepted")
            {
                FileReceiveOutcome::AcceptedAckRequest { flushed } => {
                    stats.ack_requests += 1;
                    if let Some(batch) = flushed {
                        stats.flushed_batches.push(batch);
                    }
                }
                other => panic!("ack request gave unexpected outcome: {other:?}"),
            }
            drain_acks(session, sender, receiver, &mut stats);
            continue;
        }
        sent.insert(index);
        stats.chunks_sent += 1;
        match receiver
            .receive_wire_frame(session, &frame)
            .expect("chunk accepted")
        {
            FileReceiveOutcome::AcceptedChunk { .. } => {}
            other => panic!("chunk gave unexpected outcome: {other:?}"),
        }
        drain_acks(session, sender, receiver, &mut stats);
    }
    panic!("pump did not complete within the iteration bound");
}

/// Drain every pending ACK batch from the receiver into the sender.
fn drain_acks(
    session: &mut Session,
    sender: &mut FileTransferAdapter,
    receiver: &mut FileTransferAdapter,
    stats: &mut PumpStats,
) {
    loop {
        let Some(frame) = receiver
            .next_ack_batch_frame(session, nonce())
            .expect("ack batch frame builds")
        else {
            return;
        };
        match sender
            .receive_wire_frame(session, &frame)
            .expect("ack batch accepted")
        {
            FileReceiveOutcome::AcceptedAckBatch { applied } => {
                stats.ack_batches_applied += applied;
            }
            other => panic!("ack batch gave unexpected outcome: {other:?}"),
        }
    }
}

/// Decode an adapter-built ack-batch frame and return its indices.
/// The v2 body starts with the 16-byte transfer_id prefix, so the
/// batch itself decodes from offset 17.
fn decode_ack_batch_indices(wire: &[u8]) -> Vec<u32> {
    let frame = decode_trusted_frame(wire).expect("ack frame must decode");
    let TrustedInner::Control(control) = frame.inner else {
        panic!("ack frame must carry a Control inner message");
    };
    assert_eq!(control.parameters[0], FileMessageKind::ChunkAckBatch.byte());
    assert!(
        control.parameters.len() >= 17,
        "v2 ack body carries a 16-byte transfer_id prefix"
    );
    ChunkAckBatch::decode(&control.parameters[17..])
        .expect("ack batch body must decode")
        .indices()
        .to_vec()
}

/// Assert a rejection's three-part contract: wire code, whether
/// the session closed, and that the receiver state (confirmed
/// bitmap, bit-for-bit — not just its count) is unchanged.
fn assert_rejected(
    err: &FileAdapterError,
    code: &str,
    closed: bool,
    session: &Session,
    receiver_confirmed_before: &[bool],
    receiver: &FileTransferAdapter,
) {
    assert_eq!(err.wire_code(), code, "wire code for {err:?}");
    assert_eq!(err.session_closed(), closed, "session_closed for {err:?}");
    assert_eq!(
        session.state() == SessionState::Closed,
        closed,
        "session state for {err:?}"
    );
    assert_eq!(
        receiver.receiver_confirmed_bitmap(),
        receiver_confirmed_before,
        "receiver bitmap must be unchanged bit-for-bit after {code}"
    );
}

/// The sender-side mirror of `assert_rejected`: wire code, close
/// flag, and the sender's confirmed bitmap bit-for-bit unchanged.
fn assert_rejected_sender(
    err: &FileAdapterError,
    code: &str,
    closed: bool,
    session: &Session,
    sender_confirmed_before: &[bool],
    sender: &FileTransferAdapter,
) {
    assert_eq!(err.wire_code(), code, "wire code for {err:?}");
    assert_eq!(err.session_closed(), closed, "session_closed for {err:?}");
    assert_eq!(
        session.state() == SessionState::Closed,
        closed,
        "session state for {err:?}"
    );
    assert_eq!(
        sender.sender_confirmed_bitmap(),
        sender_confirmed_before,
        "sender bitmap must be unchanged bit-for-bit after {code}"
    );
}

// --- Positive: full transfers ---------------------------------------

#[test]
fn s06_adapter_small_file_end_to_end() {
    let data = pattern_bytes(100_000); // 4 chunks (32768*3 + 1696)
    let transfer_id = [0x11u8; 16];
    let manifest = make_manifest(transfer_id, "small.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &frame),
        Ok(FileReceiveOutcome::AcceptedManifest)
    );
    let stats = pump_to_complete(&mut session, &mut sender, &mut receiver);
    assert_eq!(stats.chunks_sent, 4);
    assert!(stats.ack_requests >= 1, "remainder needed an AckRequest");
    assert!(sender.sender_complete());
    assert!(receiver.receiver_complete());
    assert_eq!(receiver.receiver_assemble().unwrap(), data);
}

#[test]
fn s06_adapter_paged_manifest_out_of_order() {
    // 1,025 chunks -> 2 pages; pages arrive in reverse order.
    let data = pattern_bytes(1_025 * 32_768);
    let transfer_id = [0x22u8; 16];
    let manifest = make_manifest(transfer_id, "paged.bin", &data);
    assert_eq!(manifest.chunk_count(), 1_025);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let header = sender.manifest_header_frame(&session, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &header),
        Ok(FileReceiveOutcome::AcceptedManifestHeader { assembled: false })
    );
    // Page 1 first, then page 0: the second page completes it.
    let page1 = sender.manifest_page_frame(&session, 1, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &page1),
        Ok(FileReceiveOutcome::AcceptedManifestPage { assembled: false })
    );
    let page0 = sender.manifest_page_frame(&session, 0, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &page0),
        Ok(FileReceiveOutcome::AcceptedManifestPage { assembled: true })
    );
    let stats = pump_to_complete(&mut session, &mut sender, &mut receiver);
    assert_eq!(stats.chunks_sent, 1_025);
    assert!(sender.sender_complete());
    assert!(receiver.receiver_complete());
    assert_eq!(receiver.receiver_assemble().unwrap(), data);
}

#[test]
fn s06_adapter_ack_request_flushes_remainder() {
    // 65 chunks: one full batch of 64, then a remainder of 1 that
    // only an AckRequest flushes (D05-R1 over the wire).
    let data = pattern_bytes(65 * 32_768);
    let transfer_id = [0x33u8; 16];
    let manifest = make_manifest(transfer_id, "sixtyfive.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &frame),
        Ok(FileReceiveOutcome::AcceptedManifest)
    );
    let stats = pump_to_complete(&mut session, &mut sender, &mut receiver);
    assert_eq!(stats.chunks_sent, 65);
    assert_eq!(stats.ack_batches_applied, 65);
    // The flushed remainder batch is exactly [64].
    assert!(
        stats.flushed_batches.iter().any(|b| b.indices() == [64]),
        "expected a flushed remainder batch [64]; got {:?}",
        stats.flushed_batches
    );
    assert!(sender.sender_complete());
    assert_eq!(receiver.receiver_assemble().unwrap(), data);
}

#[test]
fn s06_adapter_resume_round_trip() {
    let data = pattern_bytes(100_000); // 4 chunks
    let transfer_id = [0x44u8; 16];
    let manifest = make_manifest(transfer_id, "resume.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    // Generation 1: manifest + chunks 0 and 1, then the drop.
    // Chunk 0 is followed by an AckRequest so the sender learns
    // it and offers chunk 1 next (without acks `next_chunk`
    // re-offers the first unconfirmed chunk).
    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    receiver.receive_wire_frame(&mut session, &chunk0).unwrap();
    let request = sender.ack_request_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &request).unwrap();
    let mut stats = PumpStats {
        chunks_sent: 0,
        ack_requests: 0,
        ack_batches_applied: 0,
        flushed_batches: Vec::new(),
    };
    drain_acks(&mut session, &mut sender, &mut receiver, &mut stats);
    assert_eq!(sender.sender_confirmed_count(), 1);
    let chunk1 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    receiver.receive_wire_frame(&mut session, &chunk1).unwrap();
    assert_eq!(receiver.receiver_confirmed_count(), 2);
    assert_eq!(sender.sender_confirmed_count(), 1);

    // New generation: both ends re-bind, then resume.
    recover_session(&mut session);
    sender.reauth(2).unwrap();
    receiver.reauth(2).unwrap();

    let request = sender.resume_request_frame(&session, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &request),
        Ok(FileReceiveOutcome::AcceptedResumeRequest)
    );
    let response = receiver.resume_response_frame(&session, nonce()).unwrap();
    assert_eq!(
        sender.receive_wire_frame(&mut session, &response),
        Ok(FileReceiveOutcome::AcceptedResumeResponse {
            restored_confirmed: 2
        })
    );
    assert_eq!(sender.sender_confirmed_count(), 2);

    // Only the unconfirmed chunks are sent from here on.
    let stats = pump_to_complete(&mut session, &mut sender, &mut receiver);
    assert_eq!(stats.chunks_sent, 2, "only chunks 2 and 3 may be sent");
    assert!(sender.sender_complete());
    assert!(receiver.receiver_complete());
    assert_eq!(receiver.receiver_assemble().unwrap(), data);
}

// --- Negative: replay / generation / authorization -------------------

#[test]
fn s06_adapter_replay_nonce_rejected_without_close() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0x55u8; 16];
    let manifest = make_manifest(transfer_id, "replay.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    assert!(matches!(
        receiver.receive_wire_frame(&mut session, &chunk0),
        Ok(FileReceiveOutcome::AcceptedChunk { index: 0, .. })
    ));
    // The exact same bytes again: same nonce, replayed.
    let err = receiver
        .receive_wire_frame(&mut session, &chunk0)
        .unwrap_err();
    assert_rejected(
        &err,
        "NONCE_REPLAY",
        false,
        &session,
        &[true, false, false, false],
        &receiver,
    );
    // The session is still alive. The sender re-offers chunk 0
    // (its confirmed bitmap lags the receiver): same content, fresh
    // nonce, accepted idempotently without re-confirming.
    let chunk0_again = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    assert!(matches!(
        receiver.receive_wire_frame(&mut session, &chunk0_again),
        Ok(FileReceiveOutcome::AcceptedChunk {
            index: 0,
            newly_confirmed: false,
            ..
        })
    ));
    assert_eq!(receiver.receiver_confirmed_count(), 1);
    // An AckRequest advances the sender, and chunk 1 flows.
    let request = sender.ack_request_frame(&session, nonce()).unwrap();
    assert!(matches!(
        receiver.receive_wire_frame(&mut session, &request),
        Ok(FileReceiveOutcome::AcceptedAckRequest { flushed: Some(_) })
    ));
    let mut stats = PumpStats {
        chunks_sent: 0,
        ack_requests: 0,
        ack_batches_applied: 0,
        flushed_batches: Vec::new(),
    };
    drain_acks(&mut session, &mut sender, &mut receiver, &mut stats);
    assert_eq!(sender.sender_confirmed_count(), 1);
    let chunk1 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    assert!(matches!(
        receiver.receive_wire_frame(&mut session, &chunk1),
        Ok(FileReceiveOutcome::AcceptedChunk { index: 1, .. })
    ));
    assert_eq!(receiver.receiver_confirmed_count(), 2);
}

#[test]
fn s06_adapter_old_generation_frame_rejected_session_survives() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0x66u8; 16];
    let manifest = make_manifest(transfer_id, "oldgen.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    recover_session(&mut session);
    sender.reauth(2).unwrap();
    receiver.reauth(2).unwrap();

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();

    // A generation-1 frame in a generation-2 session.
    let gen2_chunk = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    let stale = rebuild_wire(&gen2_chunk, |envelope, control| {
        envelope.generation = 1;
        control.generation = 1;
    });
    let err = receiver
        .receive_wire_frame(&mut session, &stale)
        .unwrap_err();
    assert_rejected(
        &err,
        "SESSION_EXPIRED",
        false,
        &session,
        &[false, false, false, false],
        &receiver,
    );
    // The current-generation frame is still accepted afterwards.
    let fresh = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    assert!(matches!(
        receiver.receive_wire_frame(&mut session, &fresh),
        Ok(FileReceiveOutcome::AcceptedChunk { index: 0, .. })
    ));
}

#[test]
fn s06_adapter_read_only_session_chunk_denied() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0x77u8; 16];
    let manifest = make_manifest(transfer_id, "readonly.bin", &data);
    let mut session = view_only_session();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    // The frame must carry this session's id, so it is built raw:
    // the adapter itself would refuse to build it without FileRead.
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::Manifest.byte(),
        &manifest.encode(),
    );
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(&err, "POLICY_DENIED", false, &session, &[], &receiver);
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn s06_adapter_no_authorization_snapshot_denied() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0x88u8; 16];
    let manifest = make_manifest(transfer_id, "noauth.bin", &data);
    let mut session = unauthenticated_session();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::Manifest.byte(),
        &manifest.encode(),
    );
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(&err, "POLICY_DENIED", false, &session, &[], &receiver);
}

#[test]
fn s06_adapter_wrong_transfer_id_denied() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0x99u8; 16];
    let other_id = [0xAAu8; 16];
    let manifest = make_manifest(transfer_id, "right.bin", &data);
    let other_manifest = make_manifest(other_id, "wrong.bin", &data);
    let mut session = input_ready_session();
    let mut other_sender =
        FileTransferAdapter::new_sender(other_id, other_manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    // Wrong-transfer manifest.
    let frame = other_sender.manifest_frame(&session, nonce()).unwrap();
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(&err, "POLICY_DENIED", false, &session, &[], &receiver);

    // Right manifest, then a wrong-transfer chunk.
    let sender = FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    let wrong_chunk = other_sender
        .next_chunk_frame(&session, nonce())
        .unwrap()
        .unwrap();
    let err = receiver
        .receive_wire_frame(&mut session, &wrong_chunk)
        .unwrap_err();
    assert_rejected(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[false, false, false, false],
        &receiver,
    );
}

#[test]
fn s06_adapter_wrong_direction_kind_denied() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xBBu8; 16];
    let manifest = make_manifest(transfer_id, "direction.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    // A ChunkAckBatch arriving at the receiver instance.
    let batch = ChunkAckBatch::new(vec![0]).unwrap();
    let ack_frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &batch.encode(),
    );
    let err = receiver
        .receive_wire_frame(&mut session, &ack_frame)
        .unwrap_err();
    assert_rejected(&err, "POLICY_DENIED", false, &session, &[], &receiver);

    // A Chunk arriving at the sender instance.
    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    let err = sender.receive_wire_frame(&mut session, &chunk).unwrap_err();
    assert_eq!(err.wire_code(), "POLICY_DENIED");
    assert!(!err.session_closed());
    assert_eq!(session.state(), SessionState::InputReady);
}

// --- Negative: malformed frames close the session --------------------

#[test]
fn s06_adapter_out_of_range_index_closes_session() {
    let data = pattern_bytes(100_000); // 4 chunks
    let transfer_id = [0xCCu8; 16];
    let manifest = make_manifest(transfer_id, "oor.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    receiver.receive_wire_frame(&mut session, &chunk0).unwrap();
    assert_eq!(receiver.receiver_confirmed_count(), 1);
    // Build one more frame BEFORE the out-of-range frame closes
    // the session: afterwards no new frame can be built (the
    // sender's bitmap still lags, so this re-offers chunk 0 —
    // either way it must be refused as expired once closed).
    let later_chunk = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();

    // Index == chunk_count: out of range, not a gap.
    let mut body = Vec::with_capacity(20);
    body.extend_from_slice(&transfer_id);
    body.extend_from_slice(&4u32.to_be_bytes());
    let oor = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::Chunk.byte(),
        &body,
    );
    let err = receiver.receive_wire_frame(&mut session, &oor).unwrap_err();
    assert_rejected(
        &err,
        "MALFORMED_FRAME",
        true,
        &session,
        &[true, false, false, false],
        &receiver,
    );
    // Every later file operation is refused as expired.
    let err = receiver
        .receive_wire_frame(&mut session, &later_chunk)
        .unwrap_err();
    assert_eq!(err.wire_code(), "SESSION_EXPIRED");
    assert_eq!(
        receiver.receiver_confirmed_bitmap(),
        vec![true, false, false, false]
    );
}

#[test]
fn s06_adapter_chunk_length_mismatch_closes_session() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xDDu8; 16];
    let manifest = make_manifest(transfer_id, "lenmis.bin", &data);
    let mut session = input_ready_session();
    let sender = FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    // Chunk 0, correct index, 10 bytes instead of 32,768.
    let mut body = Vec::with_capacity(30);
    body.extend_from_slice(&transfer_id);
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&[0u8; 10]);
    let short = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::Chunk.byte(),
        &body,
    );
    let err = receiver
        .receive_wire_frame(&mut session, &short)
        .unwrap_err();
    assert_rejected(
        &err,
        "MALFORMED_FRAME",
        true,
        &session,
        &[false, false, false, false],
        &receiver,
    );
}

#[test]
fn s06_adapter_chunk_hash_mismatch_is_retryable() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xEEu8; 16];
    let manifest = make_manifest(transfer_id, "hashmis.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    // Chunk 0, right length, wrong bytes.
    let mut body = Vec::with_capacity(20 + 32_768);
    body.extend_from_slice(&transfer_id);
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&[0u8; 32_768]);
    let bad = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::Chunk.byte(),
        &body,
    );
    let err = receiver.receive_wire_frame(&mut session, &bad).unwrap_err();
    assert_rejected(
        &err,
        "CHUNK_HASH_MISMATCH",
        false,
        &session,
        &[false, false, false, false],
        &receiver,
    );
    // Retry with the correct bytes and a fresh nonce: accepted.
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    assert!(matches!(
        receiver.receive_wire_frame(&mut session, &chunk0),
        Ok(FileReceiveOutcome::AcceptedChunk { index: 0, .. })
    ));
    assert_eq!(receiver.receiver_confirmed_count(), 1);
}

#[test]
fn s06_adapter_tampered_confirmed_chunk_never_overwrites() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xF0u8; 16];
    let manifest = make_manifest(transfer_id, "tamper.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    receiver.receive_wire_frame(&mut session, &chunk0).unwrap();
    assert_eq!(receiver.receiver_confirmed_count(), 1);

    // Re-send chunk 0 with tampered content: same length, bad hash.
    let mut body = Vec::with_capacity(20 + 32_768);
    body.extend_from_slice(&transfer_id);
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&[0xFFu8; 32_768]);
    let tampered = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::Chunk.byte(),
        &body,
    );
    let err = receiver
        .receive_wire_frame(&mut session, &tampered)
        .unwrap_err();
    assert_rejected(
        &err,
        "CHUNK_HASH_MISMATCH",
        false,
        &session,
        &[true, false, false, false],
        &receiver,
    );
    // The transfer still completes with the ORIGINAL bytes.
    let stats = pump_to_complete(&mut session, &mut sender, &mut receiver);
    assert_eq!(receiver.receiver_assemble().unwrap(), data);
    // Pump re-offers chunk 0 once (idempotent accept, no rewrite),
    // then sends chunks 1, 2, 3.
    assert_eq!(stats.chunks_sent, 4);
}

#[test]
fn s06_adapter_manifest_conflict_keeps_original() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xF1u8; 16];
    let manifest = make_manifest(transfer_id, "first.bin", &data);
    let conflicting = make_manifest(transfer_id, "other.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    let conflict_frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::Manifest.byte(),
        &conflicting.encode(),
    );
    let err = receiver
        .receive_wire_frame(&mut session, &conflict_frame)
        .unwrap_err();
    assert_rejected(
        &err,
        "MANIFEST_CONFLICT",
        false,
        &session,
        &[false, false, false, false],
        &receiver,
    );
    // The original manifest is intact: its chunk 0 is accepted.
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    assert!(matches!(
        receiver.receive_wire_frame(&mut session, &chunk0),
        Ok(FileReceiveOutcome::AcceptedChunk { index: 0, .. })
    ));
}

#[test]
fn s06_adapter_nonzero_input_seq_closes_session() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xF2u8; 16];
    let manifest = make_manifest(transfer_id, "seq.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    let bad_seq = rebuild_wire(&chunk0, |envelope, control| {
        envelope.input_seq = 1;
        control.input_seq = 1;
    });
    let err = receiver
        .receive_wire_frame(&mut session, &bad_seq)
        .unwrap_err();
    assert_rejected(
        &err,
        "MALFORMED_FRAME",
        true,
        &session,
        &[false, false, false, false],
        &receiver,
    );
}

#[test]
fn s06_adapter_short_request_id_closes_session() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xF3u8; 16];
    let manifest = make_manifest(transfer_id, "shortnonce.bin", &data);
    let mut session = input_ready_session();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    // 15-byte request_id: one byte short of a nonce.
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        vec![0xABu8; 15],
        FileMessageKind::Manifest.byte(),
        &manifest.encode(),
    );
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(&err, "MALFORMED_FRAME", true, &session, &[], &receiver);
}

#[test]
fn s06_adapter_missing_request_id_closes_session() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xF4u8; 16];
    let manifest = make_manifest(transfer_id, "nononce.bin", &data);
    let mut session = input_ready_session();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        vec![],
        FileMessageKind::Manifest.byte(),
        &manifest.encode(),
    );
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(&err, "MALFORMED_FRAME", true, &session, &[], &receiver);
}

#[test]
fn s06_adapter_unknown_kind_closes_session() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xF5u8; 16];
    let manifest = make_manifest(transfer_id, "kind.bin", &data);
    let mut session = input_ready_session();
    let sender = FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    let unknown = rebuild_wire(&frame, |_envelope, control| {
        control.parameters[0] = 0x09; // §4.2 messages have no kind yet
    });
    let err = receiver
        .receive_wire_frame(&mut session, &unknown)
        .unwrap_err();
    assert_rejected(&err, "MALFORMED_FRAME", true, &session, &[], &receiver);
}

#[test]
fn s06_adapter_generation_mismatch_between_layers_closes_session() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xF6u8; 16];
    let manifest = make_manifest(transfer_id, "genmis.bin", &data);
    let mut session = input_ready_session();
    let sender = FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    let mismatched = rebuild_wire(&frame, |_envelope, control| {
        control.generation = 2; // envelope still says 1
    });
    let err = receiver
        .receive_wire_frame(&mut session, &mismatched)
        .unwrap_err();
    assert_rejected(&err, "MALFORMED_FRAME", true, &session, &[], &receiver);
}

#[test]
fn s06_adapter_session_id_mismatch_denied_without_close() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xF7u8; 16];
    let manifest = make_manifest(transfer_id, "bind.bin", &data);
    let session_a = input_ready_session();
    let mut session_b = input_ready_session();
    assert_ne!(session_a.session_id(), session_b.session_id());
    let sender = FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    // Built under session A, fed to session B: binding fails.
    let frame = sender.manifest_frame(&session_a, nonce()).unwrap();
    let err = receiver
        .receive_wire_frame(&mut session_b, &frame)
        .unwrap_err();
    assert_rejected(&err, "POLICY_DENIED", false, &session_b, &[], &receiver);
    assert_eq!(session_b.state(), SessionState::InputReady);
}

#[test]
fn s06_adapter_not_a_file_frame_is_local_routing_error() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xF8u8; 16];
    let manifest = make_manifest(transfer_id, "notfile.bin", &data);
    let mut session = input_ready_session();
    let sender = FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    // A real Control frame that is NOT a file message.
    let control = Control {
        input_type: ProtoInputType::PointerMove as i32,
        input_seq: 0,
        parameters: vec![],
        authorization_context_ref: session.session_id().to_vec(),
        generation: 1,
    };
    let envelope = Envelope {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        message_type: ProtoMessageType::Control as i32,
        request_id: nonce().to_vec(),
        session_id: session.session_id().to_vec(),
        generation: 1,
        frame_seq: 0,
        input_seq: 0,
        payload: control.encode_to_vec(),
    };
    let not_file = encode_frame(&envelope);
    let err = receiver
        .receive_wire_frame(&mut session, &not_file)
        .unwrap_err();
    assert_eq!(err, FileAdapterError::NotAFileFrame);
    assert_eq!(err.wire_code(), "LOCAL_ROUTING_ERROR");
    assert!(!err.session_closed());
    assert_eq!(session.state(), SessionState::InputReady);

    // The session is untouched: a real file frame still works.
    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &frame),
        Ok(FileReceiveOutcome::AcceptedManifest)
    );
}

#[test]
fn s06_adapter_garbage_wire_closes_session() {
    let transfer_id = [0xF9u8; 16];
    let mut session = input_ready_session();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let err = receiver
        .receive_wire_frame(&mut session, &[0u8; 10])
        .unwrap_err();
    assert_rejected(&err, "MALFORMED_FRAME", true, &session, &[], &receiver);
}

#[test]
fn s06_adapter_oversize_length_prefix_closes_session() {
    let transfer_id = [0xFAu8; 16];
    let mut session = input_ready_session();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    // Declared length 2,000,000 > 1,048,576: FRAME_TOO_LARGE.
    let mut wire = 2_000_000u32.to_be_bytes().to_vec();
    wire.extend_from_slice(&[0u8; 10]);
    let err = receiver
        .receive_wire_frame(&mut session, &wire)
        .unwrap_err();
    assert_rejected(&err, "FRAME_TOO_LARGE", true, &session, &[], &receiver);
}

#[test]
fn s06_adapter_unsent_and_cross_generation_ack_rejected() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xFBu8; 16];
    let manifest = make_manifest(transfer_id, "unsent.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();

    // An ack for chunk 2, which this generation never sent.
    let batch = ChunkAckBatch::new(vec![2]).unwrap();
    let ack_frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &v2_body(transfer_id, &batch.encode()),
    );
    let err = sender
        .receive_wire_frame(&mut session, &ack_frame)
        .unwrap_err();
    assert_rejected_sender(
        &err,
        "SEQUENCE_VIOLATION",
        false,
        &session,
        &[false, false, false, false],
        &sender,
    );

    // Generation 1 sends chunk 0, then both ends move to 2.
    // The gen-1 send must not be confirmable in gen 2.
    let _sent = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    recover_session(&mut session);
    sender.reauth(2).unwrap();
    let batch = ChunkAckBatch::new(vec![0]).unwrap();
    let ack_frame = raw_file_frame(
        session.session_id(),
        2,
        2,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &v2_body(transfer_id, &batch.encode()),
    );
    let err = sender
        .receive_wire_frame(&mut session, &ack_frame)
        .unwrap_err();
    assert_rejected_sender(
        &err,
        "SEQUENCE_VIOLATION",
        false,
        &session,
        &[false, false, false, false],
        &sender,
    );
}

// --- Send side ----------------------------------------------------------

#[test]
fn s06_adapter_send_frame_carries_counter_without_consuming_it() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xFCu8; 16];
    let manifest = make_manifest(transfer_id, "send.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();

    // No control frame yet: the file frame carries 0.
    let frame = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    let decoded = decode_trusted_frame(&frame).unwrap();
    assert_eq!(
        decoded.envelope.message_type,
        ProtoMessageType::Control as i32
    );
    let TrustedInner::Control(control) = decoded.inner else {
        panic!("file frame must carry Control");
    };
    assert_eq!(control.input_type, ProtoInputType::FileOperation as i32);
    assert_eq!(control.input_seq, 0);
    assert_eq!(decoded.envelope.input_seq, 0);
    assert_eq!(decoded.envelope.frame_seq, 0);
    assert_eq!(decoded.envelope.request_id.len(), 16);
    assert_eq!(
        control.authorization_context_ref,
        session.session_id().to_vec()
    );
    // Building a file frame did NOT advance the control counter.
    assert_eq!(session.last_frame_seq(), None);

    // One real control frame (frame_seq 0) advances the counter.
    session.accept_frame(None, 0, 100, 100, None).unwrap();
    assert_eq!(session.last_frame_seq(), Some(0));

    // The next file frame carries 1 — and still does not consume it.
    let frame = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    let decoded = decode_trusted_frame(&frame).unwrap();
    assert_eq!(decoded.envelope.frame_seq, 1);
    assert_eq!(session.last_frame_seq(), Some(0));
}

#[test]
fn s06_adapter_oversize_control_refused_before_emit() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xFDu8; 16];
    let manifest = make_manifest(transfer_id, "big.bin", &data);
    let session = input_ready_session();
    let sender = FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();

    // A 70,000-byte body pushes the Control past 65,536.
    let huge = vec![0xABu8; 70_000];
    let err = sender
        .build_file_frame(&session, FileMessageKind::Chunk, &huge, nonce())
        .unwrap_err();
    assert_eq!(err, FileAdapterError::FrameTooLarge { closed: false });
    assert_eq!(err.wire_code(), "FRAME_TOO_LARGE");
    assert!(!err.session_closed());
    assert_eq!(sender.sender_confirmed_count(), 0);
}

#[test]
fn s06_adapter_wrong_direction_send_refused() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xFEu8; 16];
    let manifest = make_manifest(transfer_id, "wrongdir.bin", &data);
    let session = input_ready_session();
    let sender = FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    assert_eq!(
        receiver.manifest_frame(&session, nonce()).unwrap_err(),
        FileAdapterError::WrongDirection
    );
    assert_eq!(
        sender.resume_response_frame(&session, nonce()).unwrap_err(),
        FileAdapterError::WrongDirection
    );
    let mut sender = sender;
    assert_eq!(
        sender.next_ack_batch_frame(&session, nonce()).unwrap_err(),
        FileAdapterError::WrongDirection
    );
    let mut receiver = receiver;
    assert_eq!(
        receiver.next_chunk_frame(&session, nonce()).unwrap_err(),
        FileAdapterError::WrongDirection
    );
}

#[test]
fn s06_adapter_send_prechecks_refuse_without_state_change() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xFFu8; 16];
    let manifest = make_manifest(transfer_id, "precheck.bin", &data);
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();

    // Not InputReady yet: a fresh session in Created.
    let created = Session::new();
    let err = sender.next_chunk_frame(&created, nonce()).unwrap_err();
    assert_eq!(err.wire_code(), "INPUT_NOT_READY");
    assert!(!err.session_closed());

    // View-only session: no FileRead, so sending is denied.
    let view_only = view_only_session();
    let err = sender.next_chunk_frame(&view_only, nonce()).unwrap_err();
    assert_eq!(err.wire_code(), "POLICY_DENIED");
    assert!(!err.session_closed());
    // Nothing was marked sent by either refusal.
    assert_eq!(sender.sender_confirmed_count(), 0);
}

#[test]
fn s06_adapter_frame_seq_overflow_is_a_derivation_boundary() {
    // Honest coverage note (contract §4): the session counter
    // cannot be driven to u64::MAX through the public API — that
    // would take 2^64 control frames. What IS covered is the pure
    // derivation `build_file_frame` uses: at u64::MAX there is no
    // next value, so construction must refuse.
    assert_eq!(next_file_frame_seq(Some(u64::MAX)), None);
    assert_eq!(next_file_frame_seq(Some(u64::MAX - 1)), Some(u64::MAX));
    assert_eq!(next_file_frame_seq(None), Some(0));
    // The unused action import keeps the capability mapping in
    // scope for this file's send-side assertions. Receiver kinds
    // need FileWrite; sender kinds need FileRead.
    assert_eq!(FileMessageKind::Chunk.required_action(), Action::FileWrite);
    assert_eq!(
        FileMessageKind::ChunkAckBatch.required_action(),
        Action::FileRead
    );
}

// --- Lane A fixes (2026-11-24 re-verification ruling) ----------------

/// Gen-1 partial transfer shared by the resume-binding tests:
/// manifest accepted, chunk 0 confirmed on both ends, chunk 1
/// confirmed on the receiver only.
fn resume_partial_setup() -> (Session, FileTransferAdapter, FileTransferAdapter) {
    let data = pattern_bytes(100_000); // 4 chunks
    let transfer_id = [0x44u8; 16];
    let manifest = make_manifest(transfer_id, "resume.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    receiver.receive_wire_frame(&mut session, &chunk0).unwrap();
    let request = sender.ack_request_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &request).unwrap();
    let mut stats = PumpStats {
        chunks_sent: 0,
        ack_requests: 0,
        ack_batches_applied: 0,
        flushed_batches: Vec::new(),
    };
    drain_acks(&mut session, &mut sender, &mut receiver, &mut stats);
    assert_eq!(sender.sender_confirmed_count(), 1);
    let chunk1 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    receiver.receive_wire_frame(&mut session, &chunk1).unwrap();
    assert_eq!(receiver.receiver_confirmed_count(), 2);
    assert_eq!(sender.sender_confirmed_count(), 1);
    (session, sender, receiver)
}

#[test]
fn s06_adapter_manifest_header_conflict_after_manifest_accepted() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xA1u8; 16];
    let manifest = make_manifest(transfer_id, "first.bin", &data);
    let conflicting = make_manifest(transfer_id, "other.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    // The identical header is an idempotent re-presentation.
    let header = sender.manifest_header_frame(&session, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &header),
        Ok(FileReceiveOutcome::AcceptedManifestHeader { assembled: false })
    );
    // Same transfer id, different file_name: a conflict, not a no-op.
    // (The old code returned success here without comparing fields.)
    let conflict_header = ManifestHeader::from_manifest(&conflicting);
    let conflict_frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ManifestHeader.byte(),
        &conflict_header.encode(),
    );
    let err = receiver
        .receive_wire_frame(&mut session, &conflict_frame)
        .unwrap_err();
    assert_rejected(
        &err,
        "MANIFEST_CONFLICT",
        false,
        &session,
        &[false, false, false, false],
        &receiver,
    );
    // The original manifest is intact: its chunk 0 is accepted.
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    assert!(matches!(
        receiver.receive_wire_frame(&mut session, &chunk0),
        Ok(FileReceiveOutcome::AcceptedChunk { index: 0, .. })
    ));
}

#[test]
fn s06_adapter_manifest_header_conflict_before_pages_complete() {
    let data = pattern_bytes(1_025 * 32_768);
    let transfer_id = [0xA2u8; 16];
    let manifest = make_manifest(transfer_id, "paged.bin", &data);
    let conflicting = make_manifest(transfer_id, "renamed.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let header = sender.manifest_header_frame(&session, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &header),
        Ok(FileReceiveOutcome::AcceptedManifestHeader { assembled: false })
    );
    // Identical header again: idempotent.
    let header_again = sender.manifest_header_frame(&session, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &header_again),
        Ok(FileReceiveOutcome::AcceptedManifestHeader { assembled: false })
    );
    // Conflicting header while pages are still missing.
    let conflict_header = ManifestHeader::from_manifest(&conflicting);
    let conflict_frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ManifestHeader.byte(),
        &conflict_header.encode(),
    );
    let err = receiver
        .receive_wire_frame(&mut session, &conflict_frame)
        .unwrap_err();
    assert_rejected(&err, "MANIFEST_CONFLICT", false, &session, &[], &receiver);
    // The original header survives: its pages still complete it.
    let page1 = sender.manifest_page_frame(&session, 1, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &page1),
        Ok(FileReceiveOutcome::AcceptedManifestPage { assembled: false })
    );
    let page0 = sender.manifest_page_frame(&session, 0, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &page0),
        Ok(FileReceiveOutcome::AcceptedManifestPage { assembled: true })
    );
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    assert!(matches!(
        receiver.receive_wire_frame(&mut session, &chunk0),
        Ok(FileReceiveOutcome::AcceptedChunk { index: 0, .. })
    ));
}

#[test]
fn s06_adapter_manifest_page_after_assembly_idempotent_and_conflict() {
    let data = pattern_bytes(1_025 * 32_768);
    let transfer_id = [0xA3u8; 16];
    let manifest = make_manifest(transfer_id, "paged.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest.clone(), data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let header = sender.manifest_header_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &header).unwrap();
    let page1 = sender.manifest_page_frame(&session, 1, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &page1).unwrap();
    let page0 = sender.manifest_page_frame(&session, 0, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &page0),
        Ok(FileReceiveOutcome::AcceptedManifestPage { assembled: true })
    );
    let before = receiver.receiver_confirmed_bitmap();
    assert_eq!(before.len(), 1_025);
    // The identical page 0 again: an idempotent repeat, not an error.
    let page0_again = sender.manifest_page_frame(&session, 0, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &page0_again),
        Ok(FileReceiveOutcome::AcceptedManifestPage { assembled: true })
    );
    assert_eq!(receiver.receiver_confirmed_bitmap(), before);
    // Same page index, one flipped hash byte: a conflict.
    let mut tampered = ManifestPage::from_manifest(&manifest, 0).expect("page 0 exists");
    tampered.chunks[0].sha256[0] ^= 0xFF;
    let tampered_frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ManifestPage.byte(),
        &tampered.encode(),
    );
    let err = receiver
        .receive_wire_frame(&mut session, &tampered_frame)
        .unwrap_err();
    assert_rejected(
        &err,
        "MANIFEST_CONFLICT",
        false,
        &session,
        &before,
        &receiver,
    );
    // The accepted manifest is intact: chunk 0 flows.
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    assert!(matches!(
        receiver.receive_wire_frame(&mut session, &chunk0),
        Ok(FileReceiveOutcome::AcceptedChunk { index: 0, .. })
    ));
}

#[test]
fn s06_adapter_manifest_page_before_header_not_ready() {
    let data = pattern_bytes(1_025 * 32_768);
    let transfer_id = [0xA4u8; 16];
    let manifest = make_manifest(transfer_id, "paged.bin", &data);
    let mut session = input_ready_session();
    let sender = FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    // No header yet, no manifest assembled: still INPUT_NOT_READY.
    let page0 = sender.manifest_page_frame(&session, 0, nonce()).unwrap();
    let err = receiver
        .receive_wire_frame(&mut session, &page0)
        .unwrap_err();
    assert_rejected(&err, "INPUT_NOT_READY", false, &session, &[], &receiver);
    // The session survives: the header is still accepted afterwards.
    let header = sender.manifest_header_frame(&session, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &header),
        Ok(FileReceiveOutcome::AcceptedManifestHeader { assembled: false })
    );
}

#[test]
fn s06_adapter_unsolicited_resume_response_denied() {
    // Q3-F1 counter-example, verbatim: a legal sender that has
    // sent no chunk and no ResumeRequest receives a well-formed
    // ResumeResponse (current generation, fresh nonce, matching
    // chunk count, every bit confirmed). It must be refused.
    let data = pattern_bytes(100_000); // 4 chunks
    let transfer_id = [0xA0u8; 16];
    let manifest = make_manifest(transfer_id, "unsolicited.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    assert!(!sender.has_pending_resume_request());

    let mut bitmap = ConfirmedBitmap::new(4);
    for index in 0..4 {
        bitmap.set(index);
    }
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ResumeResponse.byte(),
        &v2_body(transfer_id, &bitmap.encode()),
    );
    let err = sender.receive_wire_frame(&mut session, &frame).unwrap_err();
    assert_rejected_sender(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[false, false, false, false],
        &sender,
    );
    assert_eq!(sender.sender_confirmed_count(), 0);
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn s06_adapter_resume_response_consumed_after_one_accept() {
    let (mut session, mut sender, mut receiver) = resume_partial_setup();
    recover_session(&mut session);
    sender.reauth(2).unwrap();
    receiver.reauth(2).unwrap();

    let request = sender.resume_request_frame(&session, nonce()).unwrap();
    assert!(sender.has_pending_resume_request());
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &request),
        Ok(FileReceiveOutcome::AcceptedResumeRequest)
    );
    let response = receiver.resume_response_frame(&session, nonce()).unwrap();
    assert_eq!(
        sender.receive_wire_frame(&mut session, &response),
        Ok(FileReceiveOutcome::AcceptedResumeResponse {
            restored_confirmed: 2
        })
    );
    assert!(!sender.has_pending_resume_request());
    assert_eq!(
        sender.sender_confirmed_bitmap(),
        vec![true, true, false, false]
    );
    // A second response to the same (already answered) request is
    // unsolicited now: denied, bitmap untouched.
    let second = receiver.resume_response_frame(&session, nonce()).unwrap();
    let err = sender
        .receive_wire_frame(&mut session, &second)
        .unwrap_err();
    assert_rejected_sender(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[true, true, false, false],
        &sender,
    );
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn s06_adapter_resume_request_void_after_reauth() {
    let (mut session, mut sender, mut receiver) = resume_partial_setup();
    let _request = sender.resume_request_frame(&session, nonce()).unwrap();
    assert!(sender.has_pending_resume_request());
    recover_session(&mut session);
    sender.reauth(2).unwrap();
    receiver.reauth(2).unwrap();

    // The generation-1 request is void in generation 2.
    assert!(!sender.has_pending_resume_request());
    let response = receiver.resume_response_frame(&session, nonce()).unwrap();
    let err = sender
        .receive_wire_frame(&mut session, &response)
        .unwrap_err();
    assert_rejected_sender(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[true, false, false, false],
        &sender,
    );
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn s06_adapter_cross_instance_ack_batch_rejected_when_index_unsent() {
    // Q1-F1 (b): B's genuine ack batch [0, 1, 2] is delivered to A
    // by mistake. Under body v2 the batch carries B's
    // transfer_id, so A refuses it on the binding
    // (POLICY_DENIED) before any sent-set check, and A's bitmap
    // is untouched. The same batch is valid for B — proving the
    // batch itself is well-formed and only the misrouting is at
    // fault. (Before v2 this test relied on indices 1 and 2
    // being outside A's sent set; the ruling's [0]-only
    // counter-example is covered by
    // s06_adapter_cross_instance_ack_batch_bound_to_transfer.)
    let data = pattern_bytes(100_000); // 4 chunks
    let transfer_a = [0xA5u8; 16];
    let transfer_b = [0xA6u8; 16];
    let manifest_a = make_manifest(transfer_a, "a.bin", &data);
    let manifest_b = make_manifest(transfer_b, "b.bin", &data);
    let mut session = input_ready_session();
    let mut sender_a =
        FileTransferAdapter::new_sender(transfer_a, manifest_a, data.clone(), 1).unwrap();
    let mut sender_b =
        FileTransferAdapter::new_sender(transfer_b, manifest_b, data.clone(), 1).unwrap();
    let mut receiver_a = FileTransferAdapter::new_receiver(transfer_a, 1);
    let mut receiver_b = FileTransferAdapter::new_receiver(transfer_b, 1);

    // B sends chunks 0, 1, 2 (each acked by hand so its cursor
    // advances; the receiver's ack queue is never drained here).
    let frame = sender_b.manifest_frame(&session, nonce()).unwrap();
    receiver_b.receive_wire_frame(&mut session, &frame).unwrap();
    for index in 0..3u32 {
        let chunk = sender_b
            .next_chunk_frame(&session, nonce())
            .unwrap()
            .unwrap();
        assert_eq!(decode_chunk_index(&chunk), index);
        receiver_b.receive_wire_frame(&mut session, &chunk).unwrap();
        let ack = ChunkAckBatch::new(vec![index]).unwrap();
        let ack_frame = raw_file_frame(
            session.session_id(),
            1,
            1,
            0,
            0,
            0,
            nonce().to_vec(),
            FileMessageKind::ChunkAckBatch.byte(),
            &v2_body(transfer_b, &ack.encode()),
        );
        assert_eq!(
            sender_b.receive_wire_frame(&mut session, &ack_frame),
            Ok(FileReceiveOutcome::AcceptedAckBatch { applied: 1 })
        );
    }
    assert_eq!(
        sender_b.sender_confirmed_bitmap(),
        vec![true, true, true, false]
    );

    // A sends only chunk 0.
    let frame = sender_a.manifest_frame(&session, nonce()).unwrap();
    receiver_a.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender_a
        .next_chunk_frame(&session, nonce())
        .unwrap()
        .unwrap();
    receiver_a
        .receive_wire_frame(&mut session, &chunk0)
        .unwrap();

    // B's batch, misdelivered to A. Under body v2 the batch
    // carries B's transfer_id, so A refuses it on the binding
    // itself (POLICY_DENIED) — before any sent-set check.
    let batch_b = ChunkAckBatch::new(vec![0, 1, 2]).unwrap();
    let misrouted = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &v2_body(transfer_b, &batch_b.encode()),
    );
    let err = sender_a
        .receive_wire_frame(&mut session, &misrouted)
        .unwrap_err();
    assert_rejected_sender(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[false, false, false, false],
        &sender_a,
    );

    // The same batch, correctly delivered to B, applies cleanly.
    let correct = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &v2_body(transfer_b, &batch_b.encode()),
    );
    assert_eq!(
        sender_b.receive_wire_frame(&mut session, &correct),
        Ok(FileReceiveOutcome::AcceptedAckBatch { applied: 3 })
    );
    assert_eq!(
        sender_b.sender_confirmed_bitmap(),
        vec![true, true, true, false]
    );

    // A still works: its own ack for chunk 0 applies.
    let ack_a = ChunkAckBatch::new(vec![0]).unwrap();
    let ack_frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &v2_body(transfer_a, &ack_a.encode()),
    );
    assert_eq!(
        sender_a.receive_wire_frame(&mut session, &ack_frame),
        Ok(FileReceiveOutcome::AcceptedAckBatch { applied: 1 })
    );
    assert_eq!(
        sender_a.sender_confirmed_bitmap(),
        vec![true, false, false, false]
    );
}

#[test]
fn s06_adapter_short_session_id_closes_session() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xB0u8; 16];
    let manifest = make_manifest(transfer_id, "shortsid.bin", &data);
    let mut session = input_ready_session();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    // 15-byte session_id: one byte short of the 16-byte binding.
    let mut parameters = vec![FileMessageKind::Manifest.byte()];
    parameters.extend_from_slice(&manifest.encode());
    let frame = raw_file_frame_raw(&[0x11u8; 15], 1, 1, 0, 0, 0, nonce().to_vec(), parameters);
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(&err, "MALFORMED_FRAME", true, &session, &[], &receiver);
}

#[test]
fn s06_adapter_long_request_id_closes_session() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xB1u8; 16];
    let manifest = make_manifest(transfer_id, "longnonce.bin", &data);
    let mut session = input_ready_session();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    // 17-byte request_id: one byte over the 16-byte nonce.
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        vec![0xABu8; 17],
        FileMessageKind::Manifest.byte(),
        &manifest.encode(),
    );
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(&err, "MALFORMED_FRAME", true, &session, &[], &receiver);
}

#[test]
fn s06_adapter_empty_parameters_closes_session() {
    let transfer_id = [0xB2u8; 16];
    let mut session = input_ready_session();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = raw_file_frame_raw(
        &session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        vec![],
    );
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(&err, "MALFORMED_FRAME", true, &session, &[], &receiver);
}

#[test]
fn s06_adapter_malformed_manifest_body_closes_session() {
    let transfer_id = [0xB3u8; 16];
    let mut session = input_ready_session();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::Manifest.byte(),
        b"not-a-manifest",
    );
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(&err, "MALFORMED_FRAME", true, &session, &[], &receiver);
}

#[test]
fn s06_adapter_malformed_manifest_header_body_closes_session() {
    let transfer_id = [0xB4u8; 16];
    let mut session = input_ready_session();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ManifestHeader.byte(),
        b"not-a-header",
    );
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(&err, "MALFORMED_FRAME", true, &session, &[], &receiver);
}

#[test]
fn s06_adapter_malformed_manifest_page_body_closes_session() {
    let transfer_id = [0xB5u8; 16];
    let mut session = input_ready_session();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ManifestPage.byte(),
        b"not-a-page",
    );
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(&err, "MALFORMED_FRAME", true, &session, &[], &receiver);
}

#[test]
fn s06_adapter_malformed_chunk_ack_batch_body_closes_session() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xB6u8; 16];
    let manifest = make_manifest(transfer_id, "ackbody.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();

    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &[0xFF; 10],
    );
    let err = sender.receive_wire_frame(&mut session, &frame).unwrap_err();
    assert_rejected_sender(
        &err,
        "MALFORMED_FRAME",
        true,
        &session,
        &[false, false, false, false],
        &sender,
    );
}

#[test]
fn s06_adapter_malformed_resume_response_body_closes_session() {
    let data = pattern_bytes(100_000);
    let transfer_id = [0xB7u8; 16];
    let manifest = make_manifest(transfer_id, "respbody.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();

    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ResumeResponse.byte(),
        &[0xFF; 3],
    );
    let err = sender.receive_wire_frame(&mut session, &frame).unwrap_err();
    assert_rejected_sender(
        &err,
        "MALFORMED_FRAME",
        true,
        &session,
        &[false, false, false, false],
        &sender,
    );
}

#[test]
fn s06_adapter_oversize_control_on_receive_closes_session() {
    // Receive side of the 65,536-byte Control limit (the send side
    // is covered by s06_adapter_oversize_control_refused_before_emit):
    // a Control of ~70 KiB must be refused and close the session.
    let transfer_id = [0xB8u8; 16];
    let mut session = input_ready_session();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::Manifest.byte(),
        &vec![0xAB; 70_000],
    );
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(&err, "FRAME_TOO_LARGE", true, &session, &[], &receiver);
}

#[test]
fn s06_adapter_illegal_ack_leaves_bitmap_bitwise_unchanged() {
    // Sender bitmap starts [true, false]: chunk 0 confirmed, chunk
    // 1 never sent. An ack claiming chunk 1 must be rejected and
    // the bitmap must stay exactly [true, false] — a count-only
    // assertion could not prove the bits did not move.
    let data = pattern_bytes(40_000); // 2 chunks
    let transfer_id = [0xB9u8; 16];
    let manifest = make_manifest(transfer_id, "two.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    receiver.receive_wire_frame(&mut session, &chunk0).unwrap();
    let ack0 = ChunkAckBatch::new(vec![0]).unwrap();
    let ack_frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &v2_body(transfer_id, &ack0.encode()),
    );
    assert_eq!(
        sender.receive_wire_frame(&mut session, &ack_frame),
        Ok(FileReceiveOutcome::AcceptedAckBatch { applied: 1 })
    );
    assert_eq!(sender.sender_confirmed_bitmap(), vec![true, false]);

    // Chunk 1 was never sent by this generation: unsent ack.
    let illegal = ChunkAckBatch::new(vec![1]).unwrap();
    let illegal_frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &v2_body(transfer_id, &illegal.encode()),
    );
    let err = sender
        .receive_wire_frame(&mut session, &illegal_frame)
        .unwrap_err();
    assert_rejected_sender(
        &err,
        "SEQUENCE_VIOLATION",
        false,
        &session,
        &[true, false],
        &sender,
    );
    assert_eq!(sender.sender_confirmed_count(), 1);
}

#[test]
#[should_panic(expected = "bit-for-bit")]
fn s06_adapter_assert_rejected_detects_bitmap_swap() {
    // Proof that the upgraded assert_rejected is not count-only:
    // the receiver really holds [true, false] (chunk 0 confirmed,
    // chunk 1 not), so demanding the contract against the swapped
    // bitmap [false, true] — same count, different bits — must fail.
    let data = pattern_bytes(40_000); // 2 chunks
    let transfer_id = [0xBAu8; 16];
    let manifest = make_manifest(transfer_id, "two.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    receiver.receive_wire_frame(&mut session, &chunk0).unwrap();
    assert_eq!(receiver.receiver_confirmed_bitmap(), vec![true, false]);

    // A genuine rejection (tampered re-send of chunk 0), checked
    // against the swapped bitmap: the helper must panic.
    let mut body = Vec::with_capacity(20 + 32_768);
    body.extend_from_slice(&transfer_id);
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&[0xFFu8; 32_768]);
    let tampered = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::Chunk.byte(),
        &body,
    );
    let err = receiver
        .receive_wire_frame(&mut session, &tampered)
        .unwrap_err();
    assert_rejected(
        &err,
        "CHUNK_HASH_MISMATCH",
        false,
        &session,
        &[false, true],
        &receiver,
    );
}

#[test]
fn s06_adapter_ack_request_flushes_full_batch_and_remainder() {
    // Q3-F2 / ADR-036: 65 chunks. The receiver's ack queue must
    // hold a full batch of 64 AND a pending remainder of 1 at the
    // moment of the AckRequest, and that single request must flush
    // both batches out. The chunk loop never drains the receiver's
    // ack queue (no drain_acks, no next_ack_batch_frame): the
    // sender's cursor advances only on hand-built single-chunk
    // acks, so the queue genuinely accumulates.
    let data = pattern_bytes(65 * 32_768);
    let transfer_id = [0xBB; 16];
    let manifest = make_manifest(transfer_id, "sixtyfive.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);

    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    for index in 0..65u32 {
        let chunk = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
        assert_eq!(
            decode_chunk_index(&chunk),
            index,
            "sender must offer chunk {index} next"
        );
        assert!(matches!(
            receiver.receive_wire_frame(&mut session, &chunk),
            Ok(FileReceiveOutcome::AcceptedChunk { index: got, .. }) if got == index
        ));
        let ack = ChunkAckBatch::new(vec![index]).unwrap();
        let ack_frame = raw_file_frame(
            session.session_id(),
            1,
            1,
            0,
            0,
            0,
            nonce().to_vec(),
            FileMessageKind::ChunkAckBatch.byte(),
            &v2_body(transfer_id, &ack.encode()),
        );
        assert_eq!(
            sender.receive_wire_frame(&mut session, &ack_frame),
            Ok(FileReceiveOutcome::AcceptedAckBatch { applied: 1 })
        );
    }
    assert!(sender.sender_complete());
    assert!(receiver.receiver_complete());

    // One AckRequest: the flushed batch must be the full 64.
    let request = sender.ack_request_frame(&session, nonce()).unwrap();
    let flushed = match receiver
        .receive_wire_frame(&mut session, &request)
        .expect("ack request accepted")
    {
        FileReceiveOutcome::AcceptedAckRequest { flushed } => flushed,
        other => panic!("ack request gave unexpected outcome: {other:?}"),
    };
    assert_eq!(
        flushed.as_ref().map(|b| b.indices().to_vec()),
        Some((0..64).collect::<Vec<u32>>())
    );

    // Draining now yields exactly two batches: the full 64, then [64].
    let mut drained: Vec<Vec<u32>> = Vec::new();
    while let Some(frame) = receiver
        .next_ack_batch_frame(&session, nonce())
        .expect("ack batch frame builds")
    {
        let indices = decode_ack_batch_indices(&frame);
        assert_eq!(
            sender.receive_wire_frame(&mut session, &frame),
            Ok(FileReceiveOutcome::AcceptedAckBatch {
                applied: indices.len()
            })
        );
        drained.push(indices);
    }
    assert_eq!(drained, vec![(0..64).collect::<Vec<u32>>(), vec![64]]);
    assert!(sender.sender_complete());
    assert_eq!(receiver.receiver_assemble().unwrap(), data);
}

// --- Body v2 transfer binding (QFCORE-ADR-041, Q1-F1) ----------------

/// Decode an adapter-built file frame into (kind, transfer_id
/// prefix, remainder). Every v2 body is `kind || transfer_id[16]
/// || remainder`.
fn decode_v2_body(wire: &[u8]) -> (u8, [u8; 16], Vec<u8>) {
    let frame = decode_trusted_frame(wire).expect("adapter frame must decode");
    let TrustedInner::Control(control) = frame.inner else {
        panic!("adapter frame must carry a Control inner message");
    };
    assert!(
        control.parameters.len() >= 17,
        "v2 body carries kind + 16-byte transfer_id"
    );
    let kind = control.parameters[0];
    let mut tid = [0u8; 16];
    tid.copy_from_slice(&control.parameters[1..17]);
    (kind, tid, control.parameters[17..].to_vec())
}

/// One transfer with chunk 0 sent and confirmed on the receiver:
/// sender bitmap all false (no ack delivered yet), receiver
/// bitmap [true, false, false, false] with one unflushed batch.
fn bound_transfer_setup() -> (Session, FileTransferAdapter, FileTransferAdapter) {
    let data = pattern_bytes(100_000); // 4 chunks
    let transfer_id = [0xC0u8; 16];
    let manifest = make_manifest(transfer_id, "bound.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut receiver = FileTransferAdapter::new_receiver(transfer_id, 1);
    let frame = sender.manifest_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
    receiver.receive_wire_frame(&mut session, &chunk0).unwrap();
    assert_eq!(
        receiver.receiver_confirmed_bitmap(),
        vec![true, false, false, false]
    );
    assert_eq!(
        sender.sender_confirmed_bitmap(),
        vec![false, false, false, false]
    );
    (session, sender, receiver)
}

#[test]
fn s06_adapter_v2_ack_batch_wire_shape_and_apply() {
    // Positive 0x05: the receiver's ack frame carries
    // transfer_id[16] || ChunkAckBatch::encode(), and the sender
    // applies it.
    let transfer_id = [0xC0u8; 16];
    let (mut session, mut sender, mut receiver) = bound_transfer_setup();
    // A partial batch is only queued for sending after a flush:
    // ask for it, then take the framed batch.
    let request = sender.ack_request_frame(&session, nonce()).unwrap();
    receiver.receive_wire_frame(&mut session, &request).unwrap();
    let frame = receiver
        .next_ack_batch_frame(&session, nonce())
        .unwrap()
        .unwrap();
    let (kind, tid, rest) = decode_v2_body(&frame);
    assert_eq!(kind, FileMessageKind::ChunkAckBatch.byte());
    assert_eq!(tid, transfer_id);
    assert_eq!(ChunkAckBatch::decode(&rest).unwrap().indices(), &[0]);
    assert_eq!(
        sender.receive_wire_frame(&mut session, &frame),
        Ok(FileReceiveOutcome::AcceptedAckBatch { applied: 1 })
    );
    assert_eq!(
        sender.sender_confirmed_bitmap(),
        vec![true, false, false, false]
    );
}

#[test]
fn s06_adapter_v2_ack_request_wire_shape_and_flush() {
    // Positive 0x06: the sender's ack-request frame carries
    // exactly transfer_id[16] as its body, and the receiver
    // flushes the pending batch on it.
    let transfer_id = [0xC0u8; 16];
    let (mut session, mut sender, mut receiver) = bound_transfer_setup();
    let request = sender.ack_request_frame(&session, nonce()).unwrap();
    let (kind, tid, rest) = decode_v2_body(&request);
    assert_eq!(kind, FileMessageKind::AckRequest.byte());
    assert_eq!(tid, transfer_id);
    assert!(
        rest.is_empty(),
        "v2 AckRequest body is exactly the transfer_id"
    );
    let flushed = match receiver
        .receive_wire_frame(&mut session, &request)
        .expect("ack request accepted")
    {
        FileReceiveOutcome::AcceptedAckRequest { flushed } => flushed,
        other => panic!("ack request gave unexpected outcome: {other:?}"),
    };
    assert_eq!(
        flushed.as_ref().map(|b| b.indices().to_vec()),
        Some(vec![0])
    );
    // The flushed batch is still delivered as a v2 frame.
    let batch_frame = receiver
        .next_ack_batch_frame(&session, nonce())
        .unwrap()
        .unwrap();
    let (kind, tid, rest) = decode_v2_body(&batch_frame);
    assert_eq!(kind, FileMessageKind::ChunkAckBatch.byte());
    assert_eq!(tid, transfer_id);
    assert_eq!(ChunkAckBatch::decode(&rest).unwrap().indices(), &[0]);
    assert_eq!(
        sender.receive_wire_frame(&mut session, &batch_frame),
        Ok(FileReceiveOutcome::AcceptedAckBatch { applied: 1 })
    );
    assert_eq!(
        receiver.next_ack_batch_frame(&session, nonce()).unwrap(),
        None
    );
}

#[test]
fn s06_adapter_v2_resume_response_wire_shape_and_restore() {
    // Positive 0x08: the receiver's resume-response frame carries
    // transfer_id[16] || ConfirmedBitmap::encode(), and the
    // sender restores from it.
    let transfer_id = [0x44u8; 16];
    let (mut session, mut sender, mut receiver) = resume_partial_setup();
    recover_session(&mut session);
    sender.reauth(2).unwrap();
    receiver.reauth(2).unwrap();
    let request = sender.resume_request_frame(&session, nonce()).unwrap();
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &request),
        Ok(FileReceiveOutcome::AcceptedResumeRequest)
    );
    let response = receiver.resume_response_frame(&session, nonce()).unwrap();
    let (kind, tid, rest) = decode_v2_body(&response);
    assert_eq!(kind, FileMessageKind::ResumeResponse.byte());
    assert_eq!(tid, transfer_id);
    let bitmap = ConfirmedBitmap::decode(&rest).unwrap();
    assert_eq!(bitmap.total(), 4);
    assert!(bitmap.is_confirmed(0) && bitmap.is_confirmed(1));
    assert!(!bitmap.is_confirmed(2) && !bitmap.is_confirmed(3));
    assert_eq!(
        sender.receive_wire_frame(&mut session, &response),
        Ok(FileReceiveOutcome::AcceptedResumeResponse {
            restored_confirmed: 2
        })
    );
    assert_eq!(
        sender.sender_confirmed_bitmap(),
        vec![true, true, false, false]
    );
}

#[test]
fn s06_adapter_v2_short_ack_batch_body_closes_session() {
    // A ChunkAckBatch body 1 byte short of the 16-byte prefix
    // is MALFORMED_FRAME and closes the session.
    let (mut session, mut sender, _receiver) = bound_transfer_setup();
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &[0xFF; 15],
    );
    let err = sender.receive_wire_frame(&mut session, &frame).unwrap_err();
    assert_rejected_sender(
        &err,
        "MALFORMED_FRAME",
        true,
        &session,
        &[false, false, false, false],
        &sender,
    );
}

#[test]
fn s06_adapter_v2_short_ack_request_body_closes_session() {
    // An AckRequest body shorter than 16 bytes — the empty v1
    // body and a 15-byte body — is MALFORMED_FRAME and closes.
    for body in [Vec::new(), vec![0xFF; 15]] {
        let (mut session, _sender, mut receiver) = bound_transfer_setup();
        let frame = raw_file_frame(
            session.session_id(),
            1,
            1,
            0,
            0,
            0,
            nonce().to_vec(),
            FileMessageKind::AckRequest.byte(),
            &body,
        );
        let err = receiver
            .receive_wire_frame(&mut session, &frame)
            .unwrap_err();
        assert_rejected(
            &err,
            "MALFORMED_FRAME",
            true,
            &session,
            &[true, false, false, false],
            &receiver,
        );
    }
}

#[test]
fn s06_adapter_v2_short_resume_response_body_closes_session() {
    // A ResumeResponse body 1 byte short of the 16-byte prefix
    // is MALFORMED_FRAME and closes the session.
    let (mut session, mut sender, _receiver) = bound_transfer_setup();
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ResumeResponse.byte(),
        &[0xFF; 15],
    );
    let err = sender.receive_wire_frame(&mut session, &frame).unwrap_err();
    assert_rejected_sender(
        &err,
        "MALFORMED_FRAME",
        true,
        &session,
        &[false, false, false, false],
        &sender,
    );
}

#[test]
fn s06_adapter_v2_wrong_transfer_ack_batch_denied() {
    // A well-formed v2 batch for another transfer is
    // POLICY_DENIED: no close, sender bitmap unchanged.
    let other_id = [0xC1u8; 16];
    let (mut session, mut sender, _receiver) = bound_transfer_setup();
    let batch = ChunkAckBatch::new(vec![0]).unwrap();
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &v2_body(other_id, &batch.encode()),
    );
    let err = sender.receive_wire_frame(&mut session, &frame).unwrap_err();
    assert_rejected_sender(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[false, false, false, false],
        &sender,
    );
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn s06_adapter_v2_wrong_transfer_ack_request_denied() {
    // An AckRequest carrying another transfer's id is
    // POLICY_DENIED: no close, receiver bitmap unchanged, and
    // the pending batch is still there to drain afterwards.
    let other_id = [0xC1u8; 16];
    let (mut session, sender, mut receiver) = bound_transfer_setup();
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::AckRequest.byte(),
        &other_id,
    );
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[true, false, false, false],
        &receiver,
    );
    assert_eq!(session.state(), SessionState::InputReady);
    // The refused request consumed nothing: the pending [0]
    // batch still flushes on a correct request.
    let request = sender.ack_request_frame(&session, nonce()).unwrap();
    match receiver
        .receive_wire_frame(&mut session, &request)
        .expect("correct ack request accepted")
    {
        FileReceiveOutcome::AcceptedAckRequest { flushed } => {
            assert_eq!(
                flushed.as_ref().map(|b| b.indices().to_vec()),
                Some(vec![0])
            );
        }
        other => panic!("ack request gave unexpected outcome: {other:?}"),
    }
}

#[test]
fn s06_adapter_v2_wrong_transfer_resume_response_denied() {
    // A well-formed v2 ResumeResponse for another transfer is
    // POLICY_DENIED even while a request IS pending for this
    // transfer: no close, sender bitmap unchanged, and the
    // pending request is NOT consumed — the correct response
    // still restores afterwards. (Without a pending request the
    // pending check alone would also yield POLICY_DENIED, so
    // this test is only meaningful with one outstanding.)
    let other_id = [0xC1u8; 16];
    let (mut session, mut sender, mut receiver) = resume_partial_setup();
    recover_session(&mut session);
    sender.reauth(2).unwrap();
    receiver.reauth(2).unwrap();
    let request = sender.resume_request_frame(&session, nonce()).unwrap();
    assert!(sender.has_pending_resume_request());
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &request),
        Ok(FileReceiveOutcome::AcceptedResumeRequest)
    );
    let mut bitmap = ConfirmedBitmap::new(4);
    for index in 0..4 {
        bitmap.set(index);
    }
    let frame = raw_file_frame(
        session.session_id(),
        2,
        2,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ResumeResponse.byte(),
        &v2_body(other_id, &bitmap.encode()),
    );
    let err = sender.receive_wire_frame(&mut session, &frame).unwrap_err();
    assert_rejected_sender(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[true, false, false, false],
        &sender,
    );
    assert_eq!(session.state(), SessionState::InputReady);
    assert!(sender.has_pending_resume_request());
    // The correct response still restores afterwards.
    let response = receiver.resume_response_frame(&session, nonce()).unwrap();
    assert_eq!(
        sender.receive_wire_frame(&mut session, &response),
        Ok(FileReceiveOutcome::AcceptedResumeResponse {
            restored_confirmed: 2
        })
    );
    assert_eq!(
        sender.sender_confirmed_bitmap(),
        vec![true, true, false, false]
    );
}

#[test]
fn s06_adapter_v2_overlong_ack_request_closes_session() {
    // An AckRequest body of 17 bytes (transfer_id + 1 trailing
    // byte) is MALFORMED_FRAME and closes the session.
    let transfer_id = [0xC0u8; 16];
    let (mut session, _sender, mut receiver) = bound_transfer_setup();
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::AckRequest.byte(),
        &v2_body(transfer_id, &[0x00]),
    );
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(
        &err,
        "MALFORMED_FRAME",
        true,
        &session,
        &[true, false, false, false],
        &receiver,
    );
}

#[test]
fn s06_adapter_v2_bad_ack_remainder_closes_session() {
    // Right transfer_id, broken ACK remainder: two encodings,
    // each MALFORMED_FRAME and closing. A length that is not
    // 2 + 4*count, and a declared count the bytes cannot hold.
    let transfer_id = [0xC0u8; 16];
    for rest in [
        vec![0x00, 0x01, 0x00],
        vec![0x00, 0x02, 0x00, 0x00, 0x00, 0x00],
    ] {
        let (mut session, mut sender, _receiver) = bound_transfer_setup();
        let frame = raw_file_frame(
            session.session_id(),
            1,
            1,
            0,
            0,
            0,
            nonce().to_vec(),
            FileMessageKind::ChunkAckBatch.byte(),
            &v2_body(transfer_id, &rest),
        );
        let err = sender.receive_wire_frame(&mut session, &frame).unwrap_err();
        assert_rejected_sender(
            &err,
            "MALFORMED_FRAME",
            true,
            &session,
            &[false, false, false, false],
            &sender,
        );
    }
}

#[test]
fn s06_adapter_v2_bad_bitmap_remainder_closes_session() {
    // Right transfer_id, broken bitmap remainder — and a request
    // IS pending, so this also proves a malformed remainder is
    // still MALFORMED_FRAME (close) rather than being downgraded
    // to POLICY_DENIED by the pending check (Q1-F2 order).
    let transfer_id = [0x44u8; 16];
    let (mut session, mut sender, mut receiver) = resume_partial_setup();
    recover_session(&mut session);
    sender.reauth(2).unwrap();
    receiver.reauth(2).unwrap();
    let request = sender.resume_request_frame(&session, nonce()).unwrap();
    assert!(sender.has_pending_resume_request());
    assert_eq!(
        receiver.receive_wire_frame(&mut session, &request),
        Ok(FileReceiveOutcome::AcceptedResumeRequest)
    );
    let frame = raw_file_frame(
        session.session_id(),
        2,
        2,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ResumeResponse.byte(),
        &v2_body(transfer_id, &[0xFF; 3]),
    );
    let err = sender.receive_wire_frame(&mut session, &frame).unwrap_err();
    assert_rejected_sender(
        &err,
        "MALFORMED_FRAME",
        true,
        &session,
        &[true, false, false, false],
        &sender,
    );
}

#[test]
fn s06_adapter_cross_instance_ack_batch_bound_to_transfer() {
    // QFCORE-ADR-041 Q5 counter-example, verbatim: A and B have
    // both sent chunk 0, so the old sent-set check cannot tell
    // them apart. B's genuine [0] batch, delivered to A, must be
    // refused on the transfer binding alone — POLICY_DENIED,
    // A's bitmap unchanged — while the same frame applies
    // cleanly to B and A's own batch still applies to A.
    let data = pattern_bytes(100_000); // 4 chunks
    let transfer_a = [0xC5u8; 16];
    let transfer_b = [0xC6u8; 16];
    let manifest_a = make_manifest(transfer_a, "a.bin", &data);
    let manifest_b = make_manifest(transfer_b, "b.bin", &data);
    let mut session = input_ready_session();
    let mut sender_a =
        FileTransferAdapter::new_sender(transfer_a, manifest_a, data.clone(), 1).unwrap();
    let mut sender_b =
        FileTransferAdapter::new_sender(transfer_b, manifest_b, data.clone(), 1).unwrap();
    let mut receiver_a = FileTransferAdapter::new_receiver(transfer_a, 1);
    let mut receiver_b = FileTransferAdapter::new_receiver(transfer_b, 1);

    // Both transfers send chunk 0.
    let frame = sender_a.manifest_frame(&session, nonce()).unwrap();
    receiver_a.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender_a
        .next_chunk_frame(&session, nonce())
        .unwrap()
        .unwrap();
    receiver_a
        .receive_wire_frame(&mut session, &chunk0)
        .unwrap();
    let frame = sender_b.manifest_frame(&session, nonce()).unwrap();
    receiver_b.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender_b
        .next_chunk_frame(&session, nonce())
        .unwrap()
        .unwrap();
    receiver_b
        .receive_wire_frame(&mut session, &chunk0)
        .unwrap();
    assert_eq!(sender_a.sender_confirmed_bitmap(), vec![false; 4]);
    assert_eq!(sender_b.sender_confirmed_bitmap(), vec![false; 4]);

    // B's real adapter-built [0] batch, misdelivered to A. A
    // partial batch is only queued for sending after a flush.
    let request_b = sender_b.ack_request_frame(&session, nonce()).unwrap();
    receiver_b
        .receive_wire_frame(&mut session, &request_b)
        .unwrap();
    let batch_b = receiver_b
        .next_ack_batch_frame(&session, nonce())
        .unwrap()
        .unwrap();
    let (kind, tid, rest) = decode_v2_body(&batch_b);
    assert_eq!(kind, FileMessageKind::ChunkAckBatch.byte());
    assert_eq!(tid, transfer_b);
    assert_eq!(ChunkAckBatch::decode(&rest).unwrap().indices(), &[0]);
    let err = sender_a
        .receive_wire_frame(&mut session, &batch_b)
        .unwrap_err();
    assert_rejected_sender(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[false, false, false, false],
        &sender_a,
    );
    assert_eq!(session.state(), SessionState::InputReady);

    // The SAME raw frame applies cleanly to B (QFCORE-ADR-042):
    // the binding refusal above runs before the choke point, so
    // it consumed neither the frame's nonce nor the idle clock —
    // no rebuild with a fresh nonce is needed.
    assert_eq!(
        sender_b.receive_wire_frame(&mut session, &batch_b),
        Ok(FileReceiveOutcome::AcceptedAckBatch { applied: 1 })
    );
    assert_eq!(
        sender_b.sender_confirmed_bitmap(),
        vec![true, false, false, false]
    );

    // A still works: its own [0] batch applies.
    let request_a = sender_a.ack_request_frame(&session, nonce()).unwrap();
    receiver_a
        .receive_wire_frame(&mut session, &request_a)
        .unwrap();
    let batch_a = receiver_a
        .next_ack_batch_frame(&session, nonce())
        .unwrap()
        .unwrap();
    assert_eq!(
        sender_a.receive_wire_frame(&mut session, &batch_a),
        Ok(FileReceiveOutcome::AcceptedAckBatch { applied: 1 })
    );
    assert_eq!(
        sender_a.sender_confirmed_bitmap(),
        vec![true, false, false, false]
    );
}

#[test]
fn s06_adapter_bound_rejection_reusable_ack_request() {
    // QFCORE-ADR-042: an AckRequest for B, misdelivered to A, is
    // refused on the binding BEFORE the choke point records the
    // nonce — so the very same raw frame (same nonce) is still
    // accepted by B and flushes B's pending [0] batch. The
    // refusal consumes no nonce: the session's seen-nonce count
    // is unchanged across it, and A's own pending batch is
    // untouched afterwards.
    let data = pattern_bytes(100_000); // 4 chunks
    let transfer_a = [0xC5u8; 16];
    let transfer_b = [0xC6u8; 16];
    let manifest_a = make_manifest(transfer_a, "a.bin", &data);
    let manifest_b = make_manifest(transfer_b, "b.bin", &data);
    let mut session = input_ready_session();
    let mut sender_a =
        FileTransferAdapter::new_sender(transfer_a, manifest_a, data.clone(), 1).unwrap();
    let mut sender_b =
        FileTransferAdapter::new_sender(transfer_b, manifest_b, data.clone(), 1).unwrap();
    let mut receiver_a = FileTransferAdapter::new_receiver(transfer_a, 1);
    let mut receiver_b = FileTransferAdapter::new_receiver(transfer_b, 1);

    // Both transfers send chunk 0; each receiver holds one
    // unflushed [0] batch.
    let frame = sender_a.manifest_frame(&session, nonce()).unwrap();
    receiver_a.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender_a
        .next_chunk_frame(&session, nonce())
        .unwrap()
        .unwrap();
    receiver_a
        .receive_wire_frame(&mut session, &chunk0)
        .unwrap();
    let frame = sender_b.manifest_frame(&session, nonce()).unwrap();
    receiver_b.receive_wire_frame(&mut session, &frame).unwrap();
    let chunk0 = sender_b
        .next_chunk_frame(&session, nonce())
        .unwrap()
        .unwrap();
    receiver_b
        .receive_wire_frame(&mut session, &chunk0)
        .unwrap();
    assert_eq!(
        receiver_a.receiver_confirmed_bitmap(),
        vec![true, false, false, false]
    );
    assert_eq!(
        receiver_b.receiver_confirmed_bitmap(),
        vec![true, false, false, false]
    );

    // One raw AckRequest frame for B, built by hand so the exact
    // bytes can be delivered twice.
    let nonces_before = session.seen_nonce_count();
    let request_b = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::AckRequest.byte(),
        &transfer_b,
    );
    let err = receiver_a
        .receive_wire_frame(&mut session, &request_b)
        .unwrap_err();
    assert_rejected(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[true, false, false, false],
        &receiver_a,
    );
    assert_eq!(session.state(), SessionState::InputReady);
    assert_eq!(
        session.seen_nonce_count(),
        nonces_before,
        "a binding refusal must not consume the frame's nonce"
    );

    // The same bytes, delivered to B, flush B's [0] batch.
    match receiver_b
        .receive_wire_frame(&mut session, &request_b)
        .expect("same AckRequest frame accepted by B")
    {
        FileReceiveOutcome::AcceptedAckRequest { flushed } => {
            assert_eq!(
                flushed.as_ref().map(|b| b.indices().to_vec()),
                Some(vec![0])
            );
        }
        other => panic!("ack request gave unexpected outcome: {other:?}"),
    }

    // A is untouched: its own request still flushes its [0] batch.
    let request_a = sender_a.ack_request_frame(&session, nonce()).unwrap();
    match receiver_a
        .receive_wire_frame(&mut session, &request_a)
        .expect("A's own ack request accepted")
    {
        FileReceiveOutcome::AcceptedAckRequest { flushed } => {
            assert_eq!(
                flushed.as_ref().map(|b| b.indices().to_vec()),
                Some(vec![0])
            );
        }
        other => panic!("ack request gave unexpected outcome: {other:?}"),
    }
}

#[test]
fn s06_adapter_bound_rejection_reusable_resume_response() {
    // QFCORE-ADR-042: a ResumeResponse for B, misdelivered to A,
    // is refused on the binding BEFORE the choke point records
    // the nonce — so the very same raw frame (same nonce) still
    // restores B afterwards, and A's pending request is not
    // consumed by the refusal. The refusal consumes no nonce:
    // the session's seen-nonce count is unchanged across it.
    let data = pattern_bytes(100_000); // 4 chunks
    let transfer_a = [0x44u8; 16];
    let transfer_b = [0x45u8; 16];
    let manifest_a = make_manifest(transfer_a, "resume-a.bin", &data);
    let manifest_b = make_manifest(transfer_b, "resume-b.bin", &data);
    let mut session = input_ready_session();
    let mut sender_a =
        FileTransferAdapter::new_sender(transfer_a, manifest_a, data.clone(), 1).unwrap();
    let mut sender_b =
        FileTransferAdapter::new_sender(transfer_b, manifest_b, data.clone(), 1).unwrap();
    let mut receiver_a = FileTransferAdapter::new_receiver(transfer_a, 1);
    let mut receiver_b = FileTransferAdapter::new_receiver(transfer_b, 1);

    // Both transfers reach the same partial state: chunk 0 sent
    // and confirmed on the sender, chunk 1 received but not yet
    // confirmed (receiver bitmap [true, true, false, false],
    // sender bitmap [true, false, false, false]).
    let mut stats = PumpStats {
        chunks_sent: 0,
        ack_requests: 0,
        ack_batches_applied: 0,
        flushed_batches: Vec::new(),
    };
    for (sender, receiver) in [
        (&mut sender_a, &mut receiver_a),
        (&mut sender_b, &mut receiver_b),
    ] {
        let frame = sender.manifest_frame(&session, nonce()).unwrap();
        receiver.receive_wire_frame(&mut session, &frame).unwrap();
        let chunk0 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
        receiver.receive_wire_frame(&mut session, &chunk0).unwrap();
        let request = sender.ack_request_frame(&session, nonce()).unwrap();
        receiver.receive_wire_frame(&mut session, &request).unwrap();
        drain_acks(&mut session, sender, receiver, &mut stats);
        assert_eq!(sender.sender_confirmed_count(), 1);
        let chunk1 = sender.next_chunk_frame(&session, nonce()).unwrap().unwrap();
        receiver.receive_wire_frame(&mut session, &chunk1).unwrap();
        assert_eq!(receiver.receiver_confirmed_count(), 2);
        assert_eq!(sender.sender_confirmed_count(), 1);
    }

    // New generation: both ends re-bind, then each side asks for
    // its resume bitmap.
    recover_session(&mut session);
    sender_a.reauth(2).unwrap();
    receiver_a.reauth(2).unwrap();
    sender_b.reauth(2).unwrap();
    receiver_b.reauth(2).unwrap();
    let request_a = sender_a.resume_request_frame(&session, nonce()).unwrap();
    assert_eq!(
        receiver_a.receive_wire_frame(&mut session, &request_a),
        Ok(FileReceiveOutcome::AcceptedResumeRequest)
    );
    let request_b = sender_b.resume_request_frame(&session, nonce()).unwrap();
    assert_eq!(
        receiver_b.receive_wire_frame(&mut session, &request_b),
        Ok(FileReceiveOutcome::AcceptedResumeRequest)
    );
    assert!(sender_a.has_pending_resume_request());
    assert!(sender_b.has_pending_resume_request());

    // B's genuine response, misdelivered to A first.
    let response_b = receiver_b.resume_response_frame(&session, nonce()).unwrap();
    let nonces_before = session.seen_nonce_count();
    let err = sender_a
        .receive_wire_frame(&mut session, &response_b)
        .unwrap_err();
    assert_rejected_sender(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[true, false, false, false],
        &sender_a,
    );
    assert_eq!(session.state(), SessionState::InputReady);
    assert!(sender_a.has_pending_resume_request());
    assert_eq!(
        session.seen_nonce_count(),
        nonces_before,
        "a binding refusal must not consume the frame's nonce"
    );

    // The same bytes restore B.
    assert_eq!(
        sender_b.receive_wire_frame(&mut session, &response_b),
        Ok(FileReceiveOutcome::AcceptedResumeResponse {
            restored_confirmed: 2
        })
    );
    assert_eq!(
        sender_b.sender_confirmed_bitmap(),
        vec![true, true, false, false]
    );
    // A's own response still restores A afterwards.
    let response_a = receiver_a.resume_response_frame(&session, nonce()).unwrap();
    assert_eq!(
        sender_a.receive_wire_frame(&mut session, &response_a),
        Ok(FileReceiveOutcome::AcceptedResumeResponse {
            restored_confirmed: 2
        })
    );
    assert_eq!(
        sender_a.sender_confirmed_bitmap(),
        vec![true, true, false, false]
    );
}

#[test]
fn s06_adapter_bound_rejection_does_not_refresh_idle_clock() {
    // QFCORE-ADR-042: a binding refusal must not refresh
    // `last_valid_user_action_ms`. That field has no public read
    // (deliberately — no production visibility was widened for
    // this test), so it is observed through behaviour: the idle
    // timeout must fire IDLE_TIMEOUT_MS after the last VALID
    // action, not after the refused frame. Under the old order
    // (refusal after the choke point) the clock would be pushed
    // to the refusal time and this test would fail at the
    // deadline assertion.
    let (mut session, mut sender, _receiver) = bound_transfer_setup();
    // bound_transfer_setup accepted its frames at now_ms == 0;
    // pin the idle clock to a known valid action at t = 1_000 by
    // accepting this transfer's own [0] batch.
    session.advance_clock(1_000);
    let batch = ChunkAckBatch::new(vec![0]).unwrap();
    let own = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &v2_body([0xC0u8; 16], &batch.encode()),
    );
    assert_eq!(
        sender.receive_wire_frame(&mut session, &own),
        Ok(FileReceiveOutcome::AcceptedAckBatch { applied: 1 })
    );
    let nonces_after_valid = session.seen_nonce_count();

    // 1_000 ms later the refused frame arrives: another
    // transfer's batch, misdelivered here.
    session.advance_clock(1_000);
    let refused = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &v2_body([0xC1u8; 16], &batch.encode()),
    );
    let err = sender
        .receive_wire_frame(&mut session, &refused)
        .unwrap_err();
    assert_rejected_sender(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[true, false, false, false],
        &sender,
    );
    assert_eq!(
        session.seen_nonce_count(),
        nonces_after_valid,
        "a binding refusal must not consume the frame's nonce"
    );

    // 1 ms before the idle deadline measured from the last valid
    // action (1_000 + IDLE_TIMEOUT_MS): no timeout fires.
    session.advance_clock(IDLE_TIMEOUT_MS - 1_000 - 1);
    assert_eq!(session.state(), SessionState::InputReady);
    assert!(session.check_timeouts().is_empty());
    // At exactly the deadline the idle timeout fires — 1_000 ms
    // earlier than it would had the refusal refreshed the clock.
    session.advance_clock(1);
    assert_eq!(session.check_timeouts(), vec![TimeoutKind::Idle]);
    assert_eq!(session.state(), SessionState::Closed);
}

#[test]
fn s06_adapter_old_format_ack_batch_rejected_without_fallback() {
    // A v1-format ChunkAckBatch body (no transfer_id prefix) is
    // never re-interpreted as v2 and never falls back: the short
    // [0] body (< 16 bytes) closes as MALFORMED_FRAME, while a
    // 4-index body (>= 16 bytes) is refused as POLICY_DENIED on
    // its first 16 bytes.
    let (mut session, mut sender, _receiver) = bound_transfer_setup();
    let short = ChunkAckBatch::new(vec![0]).unwrap();
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &short.encode(),
    );
    assert_eq!(short.encode().len(), 6);
    let err = sender.receive_wire_frame(&mut session, &frame).unwrap_err();
    assert_rejected_sender(
        &err,
        "MALFORMED_FRAME",
        true,
        &session,
        &[false, false, false, false],
        &sender,
    );

    let (mut session, mut sender, _receiver) = bound_transfer_setup();
    let long = ChunkAckBatch::new(vec![0, 1, 2, 3]).unwrap();
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ChunkAckBatch.byte(),
        &long.encode(),
    );
    assert_eq!(long.encode().len(), 18);
    let err = sender.receive_wire_frame(&mut session, &frame).unwrap_err();
    assert_rejected_sender(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[false, false, false, false],
        &sender,
    );
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn s06_adapter_old_format_resume_response_rejected_without_fallback() {
    // A v1-format ResumeResponse body (bare ConfirmedBitmap,
    // no prefix) is never re-interpreted as v2: the 5-byte
    // bitmap of a 4-chunk transfer closes as MALFORMED_FRAME,
    // while the 20-byte bitmap of a 128-chunk transfer is
    // refused as POLICY_DENIED on its first 16 bytes.
    let (mut session, mut sender, _receiver) = bound_transfer_setup();
    let mut bitmap = ConfirmedBitmap::new(4);
    bitmap.set(0);
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ResumeResponse.byte(),
        &bitmap.encode(),
    );
    assert_eq!(bitmap.encode().len(), 5);
    let err = sender.receive_wire_frame(&mut session, &frame).unwrap_err();
    assert_rejected_sender(
        &err,
        "MALFORMED_FRAME",
        true,
        &session,
        &[false, false, false, false],
        &sender,
    );

    // 128-chunk transfer: old bitmap body is 4 + 16 = 20 bytes.
    let data = pattern_bytes(128 * 32_768);
    let transfer_id = [0xC7u8; 16];
    let manifest = make_manifest(transfer_id, "wide.bin", &data);
    let mut session = input_ready_session();
    let mut sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data.clone(), 1).unwrap();
    let mut bitmap = ConfirmedBitmap::new(128);
    bitmap.set(0);
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::ResumeResponse.byte(),
        &bitmap.encode(),
    );
    assert_eq!(bitmap.encode().len(), 20);
    let err = sender.receive_wire_frame(&mut session, &frame).unwrap_err();
    assert_rejected_sender(
        &err,
        "POLICY_DENIED",
        false,
        &session,
        &[false; 128],
        &sender,
    );
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn s06_adapter_old_format_ack_request_rejected_without_fallback() {
    // A v1-format AckRequest body is empty (generation rode in
    // the Envelope/Control). The v2 receiver reads that as a
    // body shorter than 16 bytes: MALFORMED_FRAME, close. No
    // length-guessing, no fallback to the empty form.
    let (mut session, _sender, mut receiver) = bound_transfer_setup();
    let frame = raw_file_frame(
        session.session_id(),
        1,
        1,
        0,
        0,
        0,
        nonce().to_vec(),
        FileMessageKind::AckRequest.byte(),
        &[],
    );
    let err = receiver
        .receive_wire_frame(&mut session, &frame)
        .unwrap_err();
    assert_rejected(
        &err,
        "MALFORMED_FRAME",
        true,
        &session,
        &[true, false, false, false],
        &receiver,
    );
}
