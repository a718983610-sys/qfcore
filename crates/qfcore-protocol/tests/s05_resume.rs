//! Sprint 05 P0-4 — breakpoint resume and drop recovery.
//!
//! Follows the Sprint 03 weaknet matrix pattern: chunk frames travel
//! through the real [`FaultChannel`] (blackout injection = the dropped
//! transport), and one test moves the same frames through real
//! loopback TCP with the socket dropped mid-transfer and reconnected
//! under a new generation. The manifest format is the fixed Sprint 05
//! format (`resume.rs` module docs); the chunk-frame codec here is a
//! test-only transport envelope, not a frozen wire format.

use qfcore_protocol::file_transfer::{chunk_data, Manifest};
use qfcore_protocol::resume::{
    decode_chunk_frame, encode_chunk_frame, ReceiverState, ResumeError, ResumeReceiver,
    ResumeSender, CHUNK_SIZE,
};
use qfcore_protocol::weaknet::{ChannelKind, FaultChannel, WeaknetConfig, WeaknetHarness};
use qfcore_protocol::{Session, SessionEvent, SessionState};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

fn data(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8)
        .collect()
}

fn sha_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Build a manifest for `data` via the single `Manifest` type.
fn make_manifest(id: [u8; 16], name: &str, data: &[u8]) -> Manifest {
    let (file_sha256, chunks) = chunk_data(data);
    Manifest::new(id, name, data.len() as u64, file_sha256, chunks).unwrap()
}

/// Deterministic 100_000-byte file: 4 chunks (32768 x3 + 1792).
fn fixture() -> (Vec<u8>, Manifest) {
    let bytes = data(100_000);
    let manifest = make_manifest([0x42u8; 16], "resume.bin", &bytes);
    assert_eq!(manifest.chunk_count(), 4);
    (bytes, manifest)
}

/// Drive chunk frames from `sender` into `receiver` through a
/// [`FaultChannel`] at virtual time `now_ms`. Sends one chunk at a
/// time and delivers it before taking the next: `next_chunk` always
/// yields the first unconfirmed chunk, so batching several sends
/// before any delivery would re-offer the same chunk. Returns the
/// number of chunk frames delivered. Manifest delivery is done by
/// the caller.
fn pump_chunks(
    channel: &mut FaultChannel,
    sender: &mut ResumeSender,
    receiver: &mut ResumeReceiver,
    now_ms: u64,
    max_frames: usize,
) -> usize {
    let mut delivered = 0;
    for _ in 0..max_frames {
        let Some((index, piece)) = sender.next_chunk() else {
            break;
        };
        let frame = encode_chunk_frame(sender.generation(), index, &piece);
        channel.send(frame, ChannelKind::ReliableControl, now_ms);
        for (payload, _, _, _) in channel.poll(now_ms) {
            let (generation, index, chunk) = decode_chunk_frame(&payload).expect("chunk decodes");
            receiver
                .accept_chunk(generation, index, &chunk)
                .expect("delivered chunk accepted");
            sender.mark_confirmed(index);
            delivered += 1;
        }
    }
    delivered
}

fn drive_session_to_input_ready(session: &mut Session) {
    use qfcore_protocol::weaknet::full_authorization;
    let id = session.session_id();
    session.attach_authorization(full_authorization(id, 1));
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
    ] {
        session.apply(event).expect("drive to InputReady");
    }
    assert_eq!(session.state(), SessionState::InputReady);
}

// --- Unit: manifest boundaries --------------------------------------------

#[test]
fn p04_manifest_boundaries_empty_one_cross_last_short() {
    // Empty file: zero chunks.
    let m = make_manifest([1u8; 16], "empty.bin", &[]);
    assert_eq!(m.chunk_count(), 0);
    assert_eq!(m.file_len, 0);
    // Exactly one chunk.
    let m = make_manifest([1u8; 16], "one.bin", &data(32_768));
    assert_eq!(m.chunk_count(), 1);
    assert_eq!(m.chunks[0].len, CHUNK_SIZE);
    // Cross-boundary: 32769 bytes -> 32768 + 1.
    let m = make_manifest([1u8; 16], "two.bin", &data(32_769));
    assert_eq!(m.chunk_count(), 2);
    assert_eq!(m.chunks[1].len, 1);
    // Last chunk short.
    let (_, m) = fixture();
    assert_eq!(m.chunks[3].len, 100_000 - 3 * 32_768);
    // Chunk hashes are real SHA-256 of the payload.
    let bytes = data(100_000);
    for chunk in &m.chunks {
        let start = chunk.index as usize * CHUNK_SIZE as usize;
        let piece = &bytes[start..start + chunk.len as usize];
        let digest: [u8; 32] = Sha256::digest(piece).into();
        assert_eq!(chunk.sha256, digest);
    }
    let file_digest: [u8; 32] = Sha256::digest(&bytes).into();
    assert_eq!(m.file_sha256, file_digest);
}

#[test]
fn p04_manifest_encode_decode_round_trip() {
    let (_, manifest) = fixture();
    let bytes = manifest.encode();
    let back = Manifest::decode(&bytes).unwrap();
    assert_eq!(manifest, back);
    // Wrong chunk size on the wire is rejected.
    let mut bad = bytes.clone();
    let size_off = 4 + 1 + 16 + 2 + "resume.bin".len() + 8 + 32;
    bad[size_off..size_off + 4].copy_from_slice(&16u32.to_be_bytes());
    assert!(Manifest::decode(&bad).is_err());
    // A chunk entry whose index is out of order is rejected.
    let mut bad = bytes;
    let first_chunk_off = size_off + 4 + 4;
    bad[first_chunk_off..first_chunk_off + 4].copy_from_slice(&7u32.to_be_bytes());
    assert!(Manifest::decode(&bad).is_err());
}

#[test]
fn p04_manifest_rejects_path_names() {
    for bad in ["", "../evil", "/abs", "a/b", "a\\b", "..", "C:\\x"] {
        assert!(
            {
                let (sha, chunks) = chunk_data(&data(10));
                Manifest::new([1u8; 16], bad, 10, sha, chunks).is_err()
            },
            "must reject {bad:?}"
        );
    }
}

// --- Core resume: mid-transfer drop, no re-send of confirmed -----------

#[test]
fn p04_resume_mid_transfer_no_retransmit_of_confirmed() {
    let (bytes, manifest) = fixture();
    // Clean channel for the first leg; a blackout channel models the
    // drop for the second leg.
    let mut channel = FaultChannel::new(WeaknetConfig::default());
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest.clone(), 1).unwrap();
    let mut sender = ResumeSender::new(manifest.clone(), bytes.clone(), 1).unwrap();

    // Leg 1: chunks 0 and 1 delivered and confirmed.
    let delivered = pump_chunks(&mut channel, &mut sender, &mut receiver, 0, 2);
    assert_eq!(delivered, 2);
    assert_eq!(receiver.confirmed_bitmap(), &[true, true, false, false]);
    assert_eq!(receiver.confirmed_count(), 2);

    // Drop: the transport dies mid-transfer. Chunks 2 and 3 are sent
    // into a blackout and never arrive (Sprint 03 blackout injection).
    let mut blackout = FaultChannel::new(
        WeaknetConfig::default()
            .with_blackout(0, 60_000)
            .with_seed(9),
    );
    let mut doomed = 0;
    for _ in 0..2 {
        if let Some((index, piece)) = sender.next_chunk() {
            blackout.send(
                encode_chunk_frame(sender.generation(), index, &piece),
                ChannelKind::ReliableControl,
                0,
            );
            doomed += 1;
        }
    }
    assert_eq!(doomed, 2);
    assert_eq!(blackout.stats().dropped_blackout, 2);
    assert!(blackout.poll(0).is_empty());
    // The receiver never saw them; its bitmap is unchanged.
    assert_eq!(receiver.confirmed_bitmap(), &[true, true, false, false]);

    // Recovery: new handshake + new generation (+1). The receiver
    // re-binds; the confirmed bitmap survives; unconfirmed chunks do
    // not revive on their own.
    receiver.reauth(2).unwrap();
    assert_eq!(receiver.generation(), 2);
    assert_eq!(receiver.confirmed_bitmap(), &[true, true, false, false]);
    // Re-presenting the identical manifest is an idempotent no-op.
    receiver.accept_manifest(manifest.clone(), 2).unwrap();

    // Resume: a fresh sender seeded with the receiver's bitmap sends
    // ONLY chunks 2 and 3. Chunks 0 and 1 are never re-sent.
    let mut resumed = ResumeSender::resume(
        manifest.clone(),
        bytes.clone(),
        receiver.confirmed_bitmap(),
        2,
    )
    .unwrap();
    let delivered = pump_chunks(&mut channel, &mut resumed, &mut receiver, 0, 4);
    assert_eq!(delivered, 2, "only the two missing chunks are delivered");
    assert_eq!(
        resumed.sent_confirmed_total(),
        0,
        "no confirmed chunk re-sent"
    );
    assert_eq!(resumed.sent_total(), 2);
    assert_eq!(receiver.state(), ReceiverState::Complete);
    assert_eq!(receiver.confirmed_bitmap(), &[true, true, true, true]);
    let assembled = receiver.assemble().expect("complete file assembles");
    assert_eq!(assembled, bytes);
    assert_eq!(sha_hex(&assembled), sha_hex(&bytes));
    receiver.verify_file_hash().unwrap();
}

// --- Break positions ------------------------------------------------------

#[test]
fn p04_break_before_manifest_exchange() {
    let (bytes, manifest) = fixture();
    // The manifest itself is lost in a blackout before any exchange:
    // the receiver is still AwaitingManifest.
    let mut blackout = FaultChannel::new(
        WeaknetConfig::default()
            .with_blackout(0, 60_000)
            .with_seed(3),
    );
    assert!(blackout
        .send(manifest.encode(), ChannelKind::ReliableControl, 0)
        .is_none());
    assert_eq!(blackout.stats().dropped_blackout, 1);
    let mut receiver = ResumeReceiver::new(1);
    assert_eq!(receiver.state(), ReceiverState::AwaitingManifest);

    // Recovery to generation 2, then the manifest arrives and the
    // whole transfer completes from scratch (nothing was confirmed).
    receiver.reauth(2).unwrap();
    receiver.accept_manifest(manifest.clone(), 2).unwrap();
    let mut channel = FaultChannel::new(WeaknetConfig::default());
    let mut sender = ResumeSender::new(manifest, bytes.clone(), 2).unwrap();
    let delivered = pump_chunks(&mut channel, &mut sender, &mut receiver, 0, 10);
    assert_eq!(delivered, 4);
    assert_eq!(sender.sent_confirmed_total(), 0);
    assert_eq!(receiver.assemble().unwrap(), bytes);
}

#[test]
fn p04_break_before_final_confirmation() {
    let (bytes, manifest) = fixture();
    let mut channel = FaultChannel::new(WeaknetConfig::default());
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest.clone(), 1).unwrap();
    let mut sender = ResumeSender::new(manifest.clone(), bytes.clone(), 1).unwrap();
    // All four chunks delivered and confirmed — but the final
    // whole-file confirmation ack is lost with the transport.
    let delivered = pump_chunks(&mut channel, &mut sender, &mut receiver, 0, 10);
    assert_eq!(delivered, 4);
    assert_eq!(receiver.state(), ReceiverState::Complete);
    assert_eq!(receiver.confirmed_bitmap(), &[true, true, true, true]);

    // Recovery: the sender learns the bitmap is fully confirmed and
    // re-sends NOTHING; the receiver just re-verifies the file hash.
    receiver.reauth(2).unwrap();
    let resumed = ResumeSender::resume(
        manifest.clone(),
        bytes.clone(),
        receiver.confirmed_bitmap(),
        2,
    )
    .unwrap();
    assert!(resumed.is_complete());
    let mut resumed = resumed;
    assert_eq!(resumed.next_chunk(), None, "nothing left to send");
    assert_eq!(resumed.sent_total(), 0);
    assert_eq!(resumed.sent_confirmed_total(), 0);
    receiver.verify_file_hash().unwrap();
    assert_eq!(receiver.assemble().unwrap(), bytes);
}

// --- Rejections: duplicates, gaps, old generation, hash ------------------

#[test]
fn p04_confirmed_chunk_resend_idempotent_same_content_rejected_if_different() {
    let (bytes, manifest) = fixture();
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest.clone(), 1).unwrap();
    let chunk0 = bytes[0..CHUNK_SIZE as usize].to_vec();
    receiver.accept_chunk(1, 0, &chunk0).unwrap();
    let bitmap_before = receiver.confirmed_bitmap().to_vec();
    let state_before = receiver.state();
    let rejected_before = receiver.rejected_total;
    // FT-033-02: re-sending the confirmed chunk 0 with identical
    // bytes is an idempotent accept — Ok(()), nothing changes, and
    // no rejection is counted.
    receiver.accept_chunk(1, 0, &chunk0).unwrap();
    assert_eq!(receiver.confirmed_bitmap(), bitmap_before.as_slice());
    assert_eq!(receiver.state(), state_before);
    assert_eq!(receiver.rejected_total, rejected_before);
    // Same index, different content: hash mismatch — rejected, and
    // the confirmed bytes are never overwritten.
    let mut tampered = chunk0.clone();
    tampered[0] ^= 0xFF;
    let err = receiver.accept_chunk(1, 0, &tampered).unwrap_err();
    assert_eq!(err, ResumeError::ChunkHashMismatch);
    assert_eq!(err.code(), "CHUNK_HASH_MISMATCH");
    assert_eq!(receiver.confirmed_bitmap(), bitmap_before.as_slice());
    assert_eq!(receiver.state(), state_before);
    // Same index, wrong length: length mismatch — rejected likewise.
    let err = receiver
        .accept_chunk(1, 0, &chunk0[..CHUNK_SIZE as usize - 1])
        .unwrap_err();
    assert_eq!(err, ResumeError::ChunkLengthMismatch);
    assert_eq!(err.code(), "MALFORMED_FRAME");
    assert_eq!(receiver.confirmed_bitmap(), bitmap_before.as_slice());
    assert_eq!(receiver.rejected_total, rejected_before + 2);
    // The transfer still completes normally afterwards, and the
    // assembled file is the original bytes (nothing overwritten).
    let mut sender =
        ResumeSender::resume(manifest, bytes.clone(), receiver.confirmed_bitmap(), 1).unwrap();
    let mut channel = FaultChannel::new(WeaknetConfig::default());
    let delivered = pump_chunks(&mut channel, &mut sender, &mut receiver, 0, 10);
    assert_eq!(delivered, 3);
    assert_eq!(receiver.state(), ReceiverState::Complete);
    assert_eq!(receiver.assemble().unwrap(), bytes);
}

#[test]
fn p04_skipped_chunk_rejected_state_unchanged() {
    let (bytes, manifest) = fixture();
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest.clone(), 1).unwrap();
    // Chunk 1 arrives while chunk 0 is missing: gap -> rejected.
    let chunk1 = bytes[CHUNK_SIZE as usize..2 * CHUNK_SIZE as usize].to_vec();
    let err = receiver.accept_chunk(1, 1, &chunk1).unwrap_err();
    assert_eq!(err, ResumeError::SkippedChunk);
    assert_eq!(err.code(), "SEQUENCE_VIOLATION");
    assert_eq!(receiver.confirmed_bitmap(), &[false, false, false, false]);
    assert_eq!(receiver.state(), ReceiverState::Receiving);
    // In-order delivery then works.
    let chunk0 = bytes[0..CHUNK_SIZE as usize].to_vec();
    receiver.accept_chunk(1, 0, &chunk0).unwrap();
    receiver.accept_chunk(1, 1, &chunk1).unwrap();
    assert_eq!(receiver.confirmed_bitmap(), &[true, true, false, false]);
}

#[test]
fn p04_old_generation_chunk_rejected_after_reauth() {
    let (bytes, manifest) = fixture();
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest.clone(), 1).unwrap();
    let chunk0 = bytes[0..CHUNK_SIZE as usize].to_vec();
    receiver.accept_chunk(1, 0, &chunk0).unwrap();
    receiver.reauth(2).unwrap();
    // The old-generation chunk 2 frame (and an old-gen re-send of the
    // confirmed chunk 0) are both rejected as stale credentials.
    let chunk2 = bytes[2 * CHUNK_SIZE as usize..3 * CHUNK_SIZE as usize].to_vec();
    let bitmap_before = receiver.confirmed_bitmap().to_vec();
    for (gen, index, piece) in [(1u64, 2u32, chunk2.clone()), (1u64, 0u32, chunk0.clone())] {
        let err = receiver.accept_chunk(gen, index, &piece).unwrap_err();
        assert_eq!(err, ResumeError::WrongGeneration);
        assert_eq!(err.code(), "SESSION_EXPIRED");
    }
    assert_eq!(receiver.confirmed_bitmap(), bitmap_before.as_slice());
    // The same chunk under the new generation is accepted.
    receiver
        .accept_chunk(2, 1, &bytes[CHUNK_SIZE as usize..2 * CHUNK_SIZE as usize])
        .unwrap();
    receiver.accept_chunk(2, 2, &chunk2).unwrap();
    assert_eq!(receiver.confirmed_count(), 3);
}

#[test]
fn p04_old_generation_manifest_and_reauth_step_rejected() {
    let (_, manifest) = fixture();
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest.clone(), 1).unwrap();
    // Re-auth must bump by exactly 1: +2 is rejected, generation stays 1.
    assert_eq!(receiver.reauth(3), Err(ResumeError::WrongGeneration));
    assert_eq!(receiver.generation(), 1);
    receiver.reauth(2).unwrap();
    // An old-generation manifest is now rejected.
    assert_eq!(
        receiver.accept_manifest(manifest.clone(), 1),
        Err(ResumeError::WrongGeneration)
    );
    // The identical manifest under the new generation is idempotent.
    receiver.accept_manifest(manifest, 2).unwrap();
}

#[test]
fn p04_hash_mismatch_chunk_rejected_state_unchanged() {
    let (bytes, manifest) = fixture();
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest.clone(), 1).unwrap();
    let mut tampered = bytes[0..CHUNK_SIZE as usize].to_vec();
    tampered[0] ^= 0xFF;
    let err = receiver.accept_chunk(1, 0, &tampered).unwrap_err();
    assert_eq!(err, ResumeError::ChunkHashMismatch);
    assert_eq!(err.code(), "CHUNK_HASH_MISMATCH");
    assert_eq!(receiver.confirmed_bitmap(), &[false, false, false, false]);
    assert_eq!(receiver.state(), ReceiverState::Receiving);
    // The untampered chunk is then accepted normally.
    receiver
        .accept_chunk(1, 0, &bytes[0..CHUNK_SIZE as usize])
        .unwrap();
    assert_eq!(receiver.confirmed_count(), 1);
}

#[test]
fn p04_chunk_before_manifest_rejected() {
    let (bytes, _) = fixture();
    let mut receiver = ResumeReceiver::new(1);
    let err = receiver
        .accept_chunk(1, 0, &bytes[0..CHUNK_SIZE as usize])
        .unwrap_err();
    assert_eq!(err, ResumeError::NotReady);
    assert_eq!(err.code(), "INPUT_NOT_READY");
    assert_eq!(receiver.state(), ReceiverState::AwaitingManifest);
}

// --- Abnormal close: TH-10 input release + Closed is terminal -----------

#[test]
fn p04_abnormal_close_releases_input_and_closed_is_terminal() {
    // Session side (TH-10, via the WeaknetHarness like Sprint 03):
    // a logical key is held and an input is unconfirmed when the
    // transport drops.
    let mut harness = WeaknetHarness::new(WeaknetConfig::default(), "lo");
    assert!(harness.session.press_logical_key());
    assert!(harness.session.queue_unconfirmed_input());
    harness.trigger_transport_lost();
    assert_eq!(harness.state(), SessionState::TransportLost);
    assert!(
        !harness.session.logical_keys_held(),
        "key must be released on loss"
    );
    assert_eq!(harness.session.dropped_unconfirmed_total(), 1);
    assert_eq!(harness.session.pending_unconfirmed(), 0);

    // The transfer side closes abnormally with the session: the
    // receiver enters Closed and never revives.
    let (bytes, manifest) = fixture();
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest.clone(), 1).unwrap();
    receiver
        .accept_chunk(1, 0, &bytes[0..CHUNK_SIZE as usize])
        .unwrap();
    receiver.close();
    assert_eq!(receiver.state(), ReceiverState::Closed);
    let err = receiver
        .accept_chunk(1, 1, &bytes[CHUNK_SIZE as usize..2 * CHUNK_SIZE as usize])
        .unwrap_err();
    assert_eq!(err, ResumeError::SessionClosed);
    assert_eq!(err.code(), "SESSION_EXPIRED");
    assert_eq!(
        receiver.accept_manifest(manifest, 1),
        Err(ResumeError::SessionClosed)
    );
    assert_eq!(receiver.reauth(2), Err(ResumeError::SessionClosed));
    assert_eq!(receiver.confirmed_bitmap(), &[true, false, false, false]);

    // The session itself goes Closed (user close after the drop) and
    // stays Closed: no event revives it, and only a fresh session
    // (new id, generation 1) can start again.
    harness
        .session
        .apply(SessionEvent::ClosedByUser)
        .expect("close after loss");
    assert_eq!(harness.state(), SessionState::Closed);
    assert!(!harness.session.logical_keys_held());
    assert!(harness
        .session
        .apply(SessionEvent::ConnectRequested)
        .is_err());
    assert!(harness
        .session
        .apply(SessionEvent::AuthorizationApproved)
        .is_err());
    let fresh = harness
        .session
        .reopen_after_closed()
        .expect("Closed reopens only as a fresh session");
    assert_ne!(fresh.session_id(), harness.session.session_id());
    assert_eq!(fresh.generation(), 1);
}

#[test]
fn p04_lease_expiry_during_recovery_closes_transfer_too() {
    // Session-level lease expiry (TH-08/F-01): the lease deadline
    // never moves while the network is down, and expiry closes the
    // session — the transfer closes with it and stays closed.
    let mut session = Session::new();
    drive_session_to_input_ready(&mut session);
    assert_eq!(session.lease_deadline(), Some(30_000));
    session
        .apply(SessionEvent::TransportLostDetected)
        .expect("loss from InputReady");
    session.advance_clock(30_000);
    session
        .apply(SessionEvent::LeaseExpired)
        .expect("lease expiry closes");
    assert_eq!(session.state(), SessionState::Closed);

    let (_, manifest) = fixture();
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest, 1).unwrap();
    receiver.close();
    assert_eq!(receiver.state(), ReceiverState::Closed);
    assert_eq!(
        receiver.accept_manifest(make_manifest([3u8; 16], "other.bin", &data(10)), 1),
        Err(ResumeError::SessionClosed)
    );
}

// --- Real loopback TCP: drop the socket mid-transfer, reconnect --------

/// One length-prefixed message on the TCP test channel:
/// tag `M` + manifest bytes, or tag `C` + chunk frame.
fn tcp_send(stream: &mut TcpStream, tag: u8, payload: &[u8]) {
    let mut msg = vec![tag];
    msg.extend_from_slice(payload);
    stream.write_all(&(msg.len() as u32).to_be_bytes()).unwrap();
    stream.write_all(&msg).unwrap();
    stream.flush().unwrap();
}

fn tcp_recv(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).ok()?;
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut msg = vec![0u8; len];
    stream.read_exact(&mut msg).ok()?;
    Some((msg[0], msg[1..].to_vec()))
}

#[test]
fn p04_real_loopback_tcp_drop_mid_transfer_then_resume() {
    let (bytes, manifest) = fixture();
    let expected_hex = sha_hex(&bytes);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let port = listener.local_addr().expect("listener addr").port();
    let (tx, rx) = mpsc::channel::<String>();

    // Server thread owns the ResumeReceiver and serves two sequential
    // connections: the first dies mid-transfer, the second resumes
    // under generation 2. It reports the final file hash.
    let server_manifest = manifest.clone();
    std::thread::spawn(move || {
        let mut receiver = ResumeReceiver::new(1);
        let mut generation = 1u64;
        for conn_no in 1..=2u8 {
            let (mut stream, _) = listener.accept().expect("accept");
            stream
                .set_read_timeout(Some(Duration::from_secs(15)))
                .expect("set timeout");
            while let Some((tag, payload)) = tcp_recv(&mut stream) {
                match tag {
                    b'M' => {
                        let m = Manifest::decode(&payload).expect("manifest decodes");
                        assert_eq!(m, server_manifest);
                        if conn_no == 1 {
                            receiver.accept_manifest(m, 1).expect("manifest gen 1");
                        } else {
                            // Generation 2 handshake first, then the
                            // identical manifest is an idempotent no-op.
                            receiver.reauth(2).expect("reauth to gen 2");
                            receiver
                                .accept_manifest(m, 2)
                                .expect("manifest re-presented");
                        }
                        stream.write_all(b"MANIFEST_OK\n").unwrap();
                    }
                    b'C' => {
                        let (gen, index, chunk) =
                            decode_chunk_frame(&payload).expect("chunk decodes");
                        assert_eq!(gen, generation);
                        receiver
                            .accept_chunk(gen, index, &chunk)
                            .expect("chunk accepted");
                        stream
                            .write_all(format!("ACK {index}\n").as_bytes())
                            .unwrap();
                    }
                    _ => panic!("unknown tag {tag}"),
                }
                stream.flush().unwrap();
                if receiver.state() == ReceiverState::Complete {
                    let assembled = receiver.assemble().expect("file assembles");
                    let hex = sha_hex(&assembled);
                    stream
                        .write_all(format!("DONE {hex}\n").as_bytes())
                        .unwrap();
                    stream.flush().unwrap();
                    let _ = tx.send(hex);
                    return;
                }
            }
            if conn_no == 1 {
                // First connection died: the next connection is the
                // resumed generation.
                generation = 2;
            }
        }
        let _ = tx.send("NO_COMPLETE".to_string());
    });

    // Client: connection 1, generation 1 — manifest + chunks 0, 1,
    // reading acks; then DROP the socket mid-transfer.
    let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect 1");
    client
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut reader = BufReader::new(client.try_clone().unwrap());
    tcp_send(&mut client, b'M', &manifest.encode());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "MANIFEST_OK");
    let mut sender = ResumeSender::new(manifest.clone(), bytes.clone(), 1).unwrap();
    for _ in 0..2 {
        let (index, piece) = sender.next_chunk().unwrap();
        tcp_send(&mut client, b'C', &encode_chunk_frame(1, index, &piece));
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), format!("ACK {index}"));
        sender.mark_confirmed(index);
    }
    assert_eq!(sender.confirmed_count(), 2);
    assert_eq!(sender.sent_confirmed_total(), 0);
    drop(reader);
    drop(client); // transport drop: socket gone mid-transfer.

    // Client: connection 2, generation 2 — new handshake, re-present
    // the manifest, resume ONLY the unconfirmed chunks 2 and 3.
    let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect 2");
    client
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut reader = BufReader::new(client.try_clone().unwrap());
    tcp_send(&mut client, b'M', &manifest.encode());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "MANIFEST_OK");
    let mut resumed =
        ResumeSender::resume(manifest, bytes.clone(), sender.confirmed_bitmap(), 2).unwrap();
    let mut sent_after_resume = 0;
    while let Some((index, piece)) = resumed.next_chunk() {
        assert!(index >= 2, "resumed sender must not re-send chunk {index}");
        tcp_send(&mut client, b'C', &encode_chunk_frame(2, index, &piece));
        sent_after_resume += 1;
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), format!("ACK {index}"));
        resumed.mark_confirmed(index);
    }
    assert_eq!(sent_after_resume, 2, "only chunks 2 and 3 re-sent");
    assert_eq!(resumed.sent_confirmed_total(), 0);
    assert!(resumed.is_complete());
    // The server sends DONE after the final ACK.
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), format!("DONE {expected_hex}"));
    let server_hex = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("server reply");
    assert_eq!(server_hex, expected_hex);
}
