//! Sprint 06 ADR-030 regression tests (QFCORE-ADR-030, 2026-11-23).
//!
//! Covers the four decided items at the model / wire level:
//! - D-01 file-frame sequencing (scheme A, conditional): the frozen
//!   layering — storage accepts any valid chunk idempotently, the
//!   protocol (resume) layer accepts only the next missing chunk,
//!   an advanced chunk is rejected and never enters the confirmed
//!   bitmap, repeat acks are idempotent.
//! - D-02 old-generation wire code: covered at the Session level in
//!   `lib.rs` (`d02_*`); this file adds the ResumeReceiver file-chunk
//!   regression (`d02_resume_receiver_old_generation_file_chunks`,
//!   `d02_closed_receiver_still_returns_session_expired`,
//!   `d02_resume_error_code_table`) — real file chunks through the
//!   receiver, not `InputPointer`.
//! - D-04 transfer-specific wire codes (scheme B): the two new codes
//!   round-trip through the proto maps and are accepted by the
//!   strict scanner on both the Error and the Handshake paths; an
//!   unknown code is still rejected.
//! - D-07 TOCTOU: the model-level negative test lives in
//!   `file_access.rs` (`validated_path_is_not_a_durable_open_authorization`);
//!   this file does not repeat it.
//!
//! What these tests deliberately do NOT cover (out of this round's
//! scope): the `contract.rs` retry table for the two new codes and
//! the version-capability gate (FT-033-07, another lane), and the
//! real-wire FILE carrier / frame_seq namespace sync (FT-033-01,
//! docs lane). FT-033-03 / FT-033-04 closed the two resume-layer
//! mappings this file previously recorded as open: `WrongGeneration`
//! now maps to `SESSION_EXPIRED` and `ChunkHashMismatch` to
//! `CHUNK_HASH_MISMATCH` (see `d02_*` / `d04_*` below). The
//! `reauth()` non-monotonic path shares the `WrongGeneration`
//! mapping, so it reports `SESSION_EXPIRED` too.

use prost::Message;
use qfcore_protocol::contract::{error_retryable, REQUIRED_ERROR_CODES};
use qfcore_protocol::file_transfer::{chunk_data, FileReceiver, Manifest, CHUNK_SIZE};
use qfcore_protocol::frame::{FrameError, RejectLayer};
use qfcore_protocol::proto::generated::{Envelope, Error as ProtoError, Handshake};
use qfcore_protocol::proto::{
    decode_trusted_frame, encode_frame, error_code_str_to_proto, proto_error_code_to_str,
    TrustedInner,
};
use qfcore_protocol::resume::{ReceiverState, ResumeError, ResumeReceiver, ResumeSender};

fn data(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8)
        .collect()
}

fn manifest_for(bytes: &[u8], name: &str) -> (Vec<u8>, Manifest) {
    let (file_sha256, chunks) = chunk_data(bytes);
    let manifest =
        Manifest::new([0xabu8; 16], name, bytes.len() as u64, file_sha256, chunks).unwrap();
    (bytes.to_vec(), manifest)
}

fn minimal_envelope_for(payload: Vec<u8>, message_type: i32) -> Envelope {
    Envelope {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        message_type,
        request_id: (1u8..=16).collect(),
        session_id: (0x11u8..=0x20).collect(),
        generation: 1,
        frame_seq: 0,
        input_seq: 0,
        payload,
    }
}

// --- D-01: frozen layering (ADR-030 §二 D-01-2) ---

#[test]
fn d01_super_advanced_chunk_rejected_and_not_confirmed() {
    // The ruling's exact example, scaled to a 6-chunk transfer:
    // confirmed 0, 1; next missing is 2; a valid, hash-correct
    // chunk 5 arrives. The protocol layer must reject it and must
    // not record it in the confirmed bitmap — storage being able
    // to write at an arbitrary offset does not make the chunk
    // protocol-accepted.
    let (bytes, manifest) = manifest_for(&data(6 * CHUNK_SIZE), "six.bin");
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest, 1).unwrap();
    receiver.accept_chunk(1, 0, &bytes[0..CHUNK_SIZE]).unwrap();
    receiver
        .accept_chunk(1, 1, &bytes[CHUNK_SIZE..2 * CHUNK_SIZE])
        .unwrap();
    assert_eq!(receiver.next_missing(), Some(2));
    let advanced = bytes[5 * CHUNK_SIZE..6 * CHUNK_SIZE].to_vec();
    let err = receiver
        .accept_chunk(1, 5, &advanced)
        .expect_err("advanced chunk must be rejected");
    assert_eq!(err, ResumeError::SkippedChunk);
    assert_eq!(err.code(), "SEQUENCE_VIOLATION");
    assert_eq!(receiver.confirmed_count(), 2);
    assert!(!receiver.confirmed_bitmap()[5]);
    assert_eq!(receiver.next_missing(), Some(2));
    // In-order delivery then works again.
    receiver
        .accept_chunk(1, 2, &bytes[2 * CHUNK_SIZE..3 * CHUNK_SIZE])
        .unwrap();
    assert_eq!(receiver.confirmed_count(), 3);
}

#[test]
fn d01_duplicate_chunk_layered_semantics() {
    // Storage primitive (FileReceiver::write_chunk): a duplicate of
    // an already-confirmed chunk with matching bytes is accepted
    // idempotently — Ok(false), no rewrite, no state change.
    // Protocol layer (ResumeReceiver::accept_chunk): the same
    // duplicate is accepted idempotently (FT-033-02) — Ok(()), no
    // rewrite, no re-confirmation, no rejection counted — but only
    // for byte-identical content; different content is rejected and
    // never overwrites the confirmed chunk.
    // Both halves of the frozen layering must hold at once.
    let dir = std::env::temp_dir().join(format!("qfcore-s06-d01-dup-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (bytes, manifest) = manifest_for(&data(70_000), "dup.bin");
    let mut storage = FileReceiver::new(manifest.clone(), &dir).unwrap();
    assert!(storage.write_chunk(0, &bytes[..CHUNK_SIZE]).unwrap());
    assert!(!storage.write_chunk(0, &bytes[..CHUNK_SIZE]).unwrap());
    assert_eq!(storage.confirmed().confirmed_count(), 1);
    let _ = std::fs::remove_dir_all(&dir);

    let mut protocol = ResumeReceiver::new(1);
    protocol.accept_manifest(manifest, 1).unwrap();
    protocol.accept_chunk(1, 0, &bytes[..CHUNK_SIZE]).unwrap();
    let rejected_before = protocol.rejected_total;
    protocol
        .accept_chunk(1, 0, &bytes[..CHUNK_SIZE])
        .expect("identical re-send of a confirmed chunk is idempotent");
    assert_eq!(protocol.confirmed_count(), 1);
    assert_eq!(protocol.rejected_total, rejected_before);
    let mut tampered = bytes[..CHUNK_SIZE].to_vec();
    tampered[0] ^= 0xFF;
    let err = protocol
        .accept_chunk(1, 0, &tampered)
        .expect_err("different content for a confirmed chunk must be rejected");
    assert_eq!(err, ResumeError::ChunkHashMismatch);
    assert_eq!(err.code(), "CHUNK_HASH_MISMATCH");
    assert_eq!(protocol.confirmed_count(), 1);
    assert_eq!(protocol.rejected_total, rejected_before + 1);
}

#[test]
fn d01_repeat_ack_is_idempotent() {
    // Repeat ChunkAck semantics (FILE-TRANSFER-v1 §8.3): marking an
    // already-confirmed chunk confirmed again changes nothing —
    // the bitmap, the confirmed count and the sender's next chunk
    // are all unaffected.
    let (bytes, manifest) = manifest_for(&data(70_000), "ack.bin");
    let mut sender = ResumeSender::new(manifest, bytes, 1).unwrap();
    sender.mark_confirmed(0);
    sender.mark_confirmed(0);
    assert_eq!(sender.confirmed_count(), 1);
    assert_eq!(sender.sent_confirmed_total(), 0);
    let (index, _) = sender.next_chunk().unwrap();
    assert_eq!(index, 1, "next chunk must skip the confirmed chunk 0");
    sender.mark_confirmed(1);
    sender.mark_confirmed(1);
    assert_eq!(sender.confirmed_count(), 2);
}

// --- D-04: the two new wire codes (ADR-030 §四) ---

#[test]
fn d04_new_wire_codes_map_both_directions() {
    // New codes take the next free numbers and never reuse one.
    assert_eq!(error_code_str_to_proto("MANIFEST_CONFLICT"), Some(15));
    assert_eq!(error_code_str_to_proto("CHUNK_HASH_MISMATCH"), Some(16));
    assert_eq!(proto_error_code_to_str(15), "MANIFEST_CONFLICT");
    assert_eq!(proto_error_code_to_str(16), "CHUNK_HASH_MISMATCH");
    // Existing codes are untouched by the extension.
    assert_eq!(error_code_str_to_proto("POLICY_DENIED"), Some(7));
    assert_eq!(error_code_str_to_proto("MALFORMED_FRAME"), Some(14));
    assert_eq!(proto_error_code_to_str(14), "MALFORMED_FRAME");
    // Unknown codes stay contained, never trusted as success.
    assert_eq!(error_code_str_to_proto("NOT_A_CODE"), None);
    assert_eq!(proto_error_code_to_str(17), "POLICY_DENIED");
    assert_eq!(proto_error_code_to_str(99), "POLICY_DENIED");
}

#[test]
fn d04_scanner_accepts_new_codes_on_error_frames() {
    // The strict scanner's error-code bound must track the enum:
    // an Error frame carrying 15 or 16 decodes through the full
    // trusted path; 17 is still an unknown enum.
    for code in [15i32, 16] {
        let error = ProtoError {
            error_code: code,
            trace_id: (1u8..=16).collect(),
            session_id: (0x11u8..=0x20).collect(),
            retryable: false,
            detail: String::new(),
        };
        let frame = decode_trusted_frame(&encode_frame(&minimal_envelope_for(
            error.encode_to_vec(),
            4,
        )))
        .unwrap_or_else(|e| panic!("error_code {code} must decode, got {e:?}"));
        match frame.inner {
            TrustedInner::Error(decoded) => assert_eq!(decoded.error_code, code),
            other => panic!("expected Error, got {other:?}"),
        }
    }
    let error = ProtoError {
        error_code: 17,
        ..Default::default()
    };
    let rejection = decode_trusted_frame(&encode_frame(&minimal_envelope_for(
        error.encode_to_vec(),
        4,
    )))
    .expect_err("error_code 17 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::EnumCheck);
}

#[test]
fn d04_scanner_accepts_new_code_on_handshake() {
    // The same bound applies to Handshake.error_code (field 10):
    // a handshake refusing with CHUNK_HASH_MISMATCH (16) must pass
    // the inner scan, and the decoded value must survive intact.
    let handshake = Handshake {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        device_signature_alg: -7,
        device_key_id: (0xA0u8..=0xBF).collect(),
        requested_capabilities: vec![1, 3],
        generation: 1,
        error_code: 16,
        ..Default::default()
    };
    let frame = decode_trusted_frame(&encode_frame(&minimal_envelope_for(
        handshake.encode_to_vec(),
        1,
    )))
    .expect("handshake with error_code 16 must decode");
    match frame.inner {
        TrustedInner::Handshake(decoded) => assert_eq!(decoded.error_code, 16),
        other => panic!("expected Handshake, got {other:?}"),
    }
}

// --- D-04: manifest idempotency compares every immutable field ---

#[test]
fn d04_manifest_identity_compares_all_immutable_fields() {
    // ADR-030 §四: the same transfer_id is the same transfer only
    // when every immutable field agrees — file_name, file_len,
    // file_sha256, chunk_size, chunk_count, manifest_sha256 and the
    // accepted chunk entries. `manifest_sha256` alone covers only
    // the chunk list, so it cannot prove two manifests identical.
    // `Manifest` equality already compares all of those fields; pin
    // that behaviour here so the doc rule has a code anchor.
    let (bytes, base) = manifest_for(&data(1000), "report.txt");
    let same = {
        let (file_sha256, chunks) = chunk_data(&bytes);
        Manifest::new(
            [0xabu8; 16],
            "report.txt",
            bytes.len() as u64,
            file_sha256,
            chunks,
        )
        .unwrap()
    };
    assert_eq!(base, same);
    // Same transfer id, same chunks, different file name: a
    // different manifest — never to be mistaken for the same
    // transfer, even though manifest_sha256 agrees.
    let renamed = {
        let (file_sha256, chunks) = chunk_data(&bytes);
        Manifest::new(
            [0xabu8; 16],
            "other.txt",
            bytes.len() as u64,
            file_sha256,
            chunks,
        )
        .unwrap()
    };
    assert_eq!(base.manifest_sha256, renamed.manifest_sha256);
    assert_ne!(base, renamed);

    // Receiver level (FT-033-05): re-presenting the renamed
    // manifest while Receiving returns MANIFEST_CONFLICT and changes
    // nothing — the stored manifest, state and confirmed bitmap all
    // survive. The byte-identical manifest is still an idempotent
    // no-op, and a manifest for a *different* transfer_id stays
    // NotReady (out of this ruling's scope). A multi-chunk file is
    // used here so the receiver is still Receiving (not Complete)
    // after confirming chunk 0.
    let (big_bytes, big_base) = manifest_for(&data(70_000), "report.txt");
    let big_renamed = {
        let (file_sha256, chunks) = chunk_data(&big_bytes);
        Manifest::new(
            [0xabu8; 16],
            "other.txt",
            big_bytes.len() as u64,
            file_sha256,
            chunks,
        )
        .unwrap()
    };
    assert_ne!(big_base, big_renamed);
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(big_base.clone(), 1).unwrap();
    receiver
        .accept_chunk(1, 0, &big_bytes[..CHUNK_SIZE])
        .unwrap();
    assert_eq!(receiver.state(), ReceiverState::Receiving);
    let bitmap_before = receiver.confirmed_bitmap().to_vec();
    let err = receiver
        .accept_manifest(big_renamed, 1)
        .expect_err("same transfer_id, different immutable fields");
    assert_eq!(err, ResumeError::ManifestConflict);
    assert_eq!(err.code(), "MANIFEST_CONFLICT");
    assert_eq!(receiver.manifest(), Some(&big_base));
    assert_eq!(receiver.state(), ReceiverState::Receiving);
    assert_eq!(receiver.confirmed_bitmap(), bitmap_before.as_slice());
    // Identical re-presentation is still fine afterwards.
    receiver.accept_manifest(big_base.clone(), 1).unwrap();
    assert_eq!(receiver.confirmed_bitmap(), bitmap_before.as_slice());
    // A different transfer_id is not a conflict: still NotReady.
    let other_id = {
        let (file_sha256, chunks) = chunk_data(&big_bytes);
        Manifest::new(
            [0x99u8; 16],
            "report.txt",
            big_bytes.len() as u64,
            file_sha256,
            chunks,
        )
        .unwrap()
    };
    let err = receiver
        .accept_manifest(other_id, 1)
        .expect_err("different transfer_id while Receiving");
    assert_eq!(err, ResumeError::NotReady);
    assert_eq!(err.code(), "INPUT_NOT_READY");
    assert_eq!(receiver.manifest(), Some(&big_base));
    assert_eq!(receiver.state(), ReceiverState::Receiving);
    assert_eq!(receiver.confirmed_bitmap(), bitmap_before.as_slice());
}

// --- D-01: idempotent re-send of a confirmed chunk (FT-033-02) ---

#[test]
fn d01_idempotent_confirmed_chunk_accepts_same_content_only() {
    let (bytes, manifest) = manifest_for(&data(70_000), "idem.bin");
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest.clone(), 1).unwrap();
    receiver.accept_chunk(1, 0, &bytes[..CHUNK_SIZE]).unwrap();
    receiver
        .accept_chunk(1, 1, &bytes[CHUNK_SIZE..2 * CHUNK_SIZE])
        .unwrap();
    assert_eq!(receiver.confirmed_bitmap(), &[true, true, false]);
    let rejected_before = receiver.rejected_total;
    // Identical re-send of confirmed chunk 1: Ok, a no-op.
    receiver
        .accept_chunk(1, 1, &bytes[CHUNK_SIZE..2 * CHUNK_SIZE])
        .expect("identical re-send must be idempotent");
    assert_eq!(receiver.confirmed_bitmap(), &[true, true, false]);
    assert_eq!(receiver.rejected_total, rejected_before);
    assert_eq!(receiver.next_missing(), Some(2));
    // Stale generation beats idempotency: an old-generation re-send
    // of a confirmed chunk is WrongGeneration, not an accept.
    let err = receiver
        .accept_chunk(0, 1, &bytes[CHUNK_SIZE..2 * CHUNK_SIZE])
        .unwrap_err();
    assert_eq!(err, ResumeError::WrongGeneration);
    assert_eq!(err.code(), "SESSION_EXPIRED");
    // After re-auth to generation 2 the same confirmed chunk, sent
    // under the new valid generation, is idempotent again.
    receiver.reauth(2).unwrap();
    receiver
        .accept_chunk(2, 1, &bytes[CHUNK_SIZE..2 * CHUNK_SIZE])
        .expect("confirmed chunk re-sent under the new generation");
    assert_eq!(receiver.confirmed_bitmap(), &[true, true, false]);
    // Different content for a confirmed chunk: length, then hash.
    let err = receiver
        .accept_chunk(2, 1, &bytes[CHUNK_SIZE..2 * CHUNK_SIZE - 1])
        .unwrap_err();
    assert_eq!(err, ResumeError::ChunkLengthMismatch);
    assert_eq!(err.code(), "MALFORMED_FRAME");
    let mut tampered = bytes[CHUNK_SIZE..2 * CHUNK_SIZE].to_vec();
    tampered[5] ^= 0xFF;
    let err = receiver.accept_chunk(2, 1, &tampered).unwrap_err();
    assert_eq!(err, ResumeError::ChunkHashMismatch);
    assert_eq!(err.code(), "CHUNK_HASH_MISMATCH");
    assert_eq!(receiver.confirmed_bitmap(), &[true, true, false]);
    // The transfer completes with the original bytes: nothing was
    // overwritten by the rejected re-sends.
    receiver
        .accept_chunk(2, 2, &bytes[2 * CHUNK_SIZE..])
        .unwrap();
    assert_eq!(receiver.state(), ReceiverState::Complete);
    assert_eq!(receiver.assemble().unwrap(), bytes);
}

// --- D-02: old-generation file chunks (FT-033-03) ---

#[test]
fn d02_resume_receiver_old_generation_file_chunks() {
    // Real file chunks through ResumeReceiver — not InputPointer.
    let (bytes, manifest) = manifest_for(&data(70_000), "gen.bin");
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest.clone(), 1).unwrap();
    receiver.accept_chunk(1, 0, &bytes[..CHUNK_SIZE]).unwrap();
    receiver.reauth(2).unwrap();
    // Old-generation chunk 1: rejected SESSION_EXPIRED, bitmap kept.
    let bitmap_before = receiver.confirmed_bitmap().to_vec();
    let err = receiver
        .accept_chunk(1, 1, &bytes[CHUNK_SIZE..2 * CHUNK_SIZE])
        .unwrap_err();
    assert_eq!(err, ResumeError::WrongGeneration);
    assert_eq!(err.code(), "SESSION_EXPIRED");
    assert_eq!(receiver.confirmed_bitmap(), bitmap_before.as_slice());
    assert_eq!(receiver.state(), ReceiverState::Receiving);
    // The rejection did not close the new session: the same chunk
    // under the current generation is accepted, and the transfer
    // still completes.
    receiver
        .accept_chunk(2, 1, &bytes[CHUNK_SIZE..2 * CHUNK_SIZE])
        .unwrap();
    assert_eq!(receiver.state(), ReceiverState::Receiving);
    receiver
        .accept_chunk(2, 2, &bytes[2 * CHUNK_SIZE..])
        .unwrap();
    assert_eq!(receiver.state(), ReceiverState::Complete);
    assert_eq!(receiver.assemble().unwrap(), bytes);
}

#[test]
fn d02_closed_receiver_still_returns_session_expired() {
    let (bytes, manifest) = manifest_for(&data(70_000), "closed.bin");
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest.clone(), 1).unwrap();
    receiver.accept_chunk(1, 0, &bytes[..CHUNK_SIZE]).unwrap();
    receiver.close();
    assert_eq!(receiver.state(), ReceiverState::Closed);
    // Every later frame — any generation — is SESSION_EXPIRED.
    for (gen, index) in [(1u64, 1u32), (2u64, 1u32)] {
        let err = receiver
            .accept_chunk(gen, index, &bytes[CHUNK_SIZE..2 * CHUNK_SIZE])
            .unwrap_err();
        assert_eq!(err, ResumeError::SessionClosed);
        assert_eq!(err.code(), "SESSION_EXPIRED");
    }
    assert_eq!(
        receiver.accept_manifest(manifest, 1),
        Err(ResumeError::SessionClosed)
    );
    assert_eq!(receiver.reauth(2), Err(ResumeError::SessionClosed));
    assert_eq!(receiver.confirmed_bitmap(), &[true, false, false]);
}

#[test]
fn d02_resume_error_code_table() {
    // FT-033-03: the full ResumeError -> wire-code table. The old
    // generation maps to SESSION_EXPIRED; no ResumeError variant
    // maps to the permanent-refusal code RECOVERY_DENIED.
    assert_eq!(ResumeError::WrongGeneration.code(), "SESSION_EXPIRED");
    assert_eq!(ResumeError::SessionClosed.code(), "SESSION_EXPIRED");
    assert_eq!(ResumeError::NotReady.code(), "INPUT_NOT_READY");
    assert_eq!(ResumeError::DuplicateChunk.code(), "SEQUENCE_VIOLATION");
    assert_eq!(ResumeError::SkippedChunk.code(), "SEQUENCE_VIOLATION");
    assert_eq!(ResumeError::ChunkIndexOutOfRange.code(), "MALFORMED_FRAME");
    assert_eq!(ResumeError::ChunkHashMismatch.code(), "CHUNK_HASH_MISMATCH");
    assert_eq!(ResumeError::ChunkLengthMismatch.code(), "MALFORMED_FRAME");
    assert_eq!(ResumeError::ManifestInvalid.code(), "MALFORMED_FRAME");
    assert_eq!(ResumeError::ManifestConflict.code(), "MANIFEST_CONFLICT");
    assert_eq!(ResumeError::AlreadyComplete.code(), "SEQUENCE_VIOLATION");
    assert_eq!(ResumeError::FileHashMismatch.code(), "MALFORMED_FRAME");
    for variant in [
        ResumeError::WrongGeneration,
        ResumeError::SessionClosed,
        ResumeError::NotReady,
        ResumeError::DuplicateChunk,
        ResumeError::SkippedChunk,
        ResumeError::ChunkIndexOutOfRange,
        ResumeError::ChunkHashMismatch,
        ResumeError::ChunkLengthMismatch,
        ResumeError::ManifestInvalid,
        ResumeError::ManifestConflict,
        ResumeError::AlreadyComplete,
        ResumeError::FileHashMismatch,
    ] {
        assert_ne!(
            variant.code(),
            "RECOVERY_DENIED",
            "{variant:?} must not map to the permanent-refusal code"
        );
    }
    // The permanent-refusal code itself is untouched: still a
    // defined, non-retryable PROTOCOL-v1 §8 code, owned by the
    // permanent identity-rejection path (recovery.rs
    // `reauth_permanent_rejection`), not by stale generations.
    assert_eq!(error_retryable("RECOVERY_DENIED"), Some(false));
    assert!(REQUIRED_ERROR_CODES.contains(&"RECOVERY_DENIED"));
}

// --- D-04: out-of-range index vs in-range gap (FT-033-06) ---

#[test]
fn d04_chunk_index_out_of_range_vs_skipped() {
    let (bytes, manifest) = manifest_for(&data(70_000), "range.bin");
    assert_eq!(manifest.chunk_count(), 3);
    let mut receiver = ResumeReceiver::new(1);
    receiver.accept_manifest(manifest, 1).unwrap();
    // Index == chunk_count: out of range -> MALFORMED_FRAME.
    let err = receiver
        .accept_chunk(1, 3, &bytes[..CHUNK_SIZE])
        .unwrap_err();
    assert_eq!(err, ResumeError::ChunkIndexOutOfRange);
    assert_eq!(err.code(), "MALFORMED_FRAME");
    // Far beyond the manifest: the same out-of-range rejection.
    let err = receiver
        .accept_chunk(1, 99, &bytes[..CHUNK_SIZE])
        .unwrap_err();
    assert_eq!(err, ResumeError::ChunkIndexOutOfRange);
    assert_eq!(err.code(), "MALFORMED_FRAME");
    assert_eq!(receiver.confirmed_bitmap(), &[false, false, false]);
    assert_eq!(receiver.state(), ReceiverState::Receiving);
    // In range but not the next missing chunk: still a sequence gap.
    let err = receiver
        .accept_chunk(1, 1, &bytes[CHUNK_SIZE..2 * CHUNK_SIZE])
        .unwrap_err();
    assert_eq!(err, ResumeError::SkippedChunk);
    assert_eq!(err.code(), "SEQUENCE_VIOLATION");
    assert_eq!(receiver.confirmed_bitmap(), &[false, false, false]);
    // In-order delivery still works after both rejections.
    receiver.accept_chunk(1, 0, &bytes[..CHUNK_SIZE]).unwrap();
    receiver
        .accept_chunk(1, 1, &bytes[CHUNK_SIZE..2 * CHUNK_SIZE])
        .unwrap();
    assert_eq!(receiver.confirmed_bitmap(), &[true, true, false]);
    // And a hash mismatch on the next missing chunk is the new
    // CHUNK_HASH_MISMATCH code (FT-033-04), not MALFORMED_FRAME.
    let mut tampered = bytes[2 * CHUNK_SIZE..].to_vec();
    tampered[0] ^= 0xFF;
    let err = receiver.accept_chunk(1, 2, &tampered).unwrap_err();
    assert_eq!(err, ResumeError::ChunkHashMismatch);
    assert_eq!(err.code(), "CHUNK_HASH_MISMATCH");
    receiver
        .accept_chunk(1, 2, &bytes[2 * CHUNK_SIZE..])
        .unwrap();
    assert_eq!(receiver.state(), ReceiverState::Complete);
}
