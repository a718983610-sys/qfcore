//! Sprint 06 ADR-030 regression tests (QFCORE-ADR-030, 2026-11-23).
//!
//! Covers the four decided items at the model / wire level:
//! - D-01 file-frame sequencing (scheme A, conditional): the frozen
//!   layering — storage accepts any valid chunk idempotently, the
//!   protocol (resume) layer accepts only the next missing chunk,
//!   an advanced chunk is rejected and never enters the confirmed
//!   bitmap, repeat acks are idempotent.
//! - D-02 old-generation wire code: covered at the Session level in
//!   `lib.rs` (`d02_*`); this file does not repeat it.
//! - D-04 transfer-specific wire codes (scheme B): the two new codes
//!   round-trip through the proto maps and are accepted by the
//!   strict scanner on both the Error and the Handshake paths; an
//!   unknown code is still rejected.
//! - D-07 TOCTOU: the model-level negative test lives in
//!   `file_access.rs` (`validated_path_is_not_a_durable_open_authorization`);
//!   this file does not repeat it.
//!
//! What these tests deliberately do NOT cover (out of this round's
//! scope, see the delivery report): the resume layer's
//! `ResumeError::WrongGeneration` still maps to `RECOVERY_DENIED`,
//! and its `ChunkHashMismatch` still maps to `MALFORMED_FRAME` —
//! both contradict the ADR-030 design doc until a follow-up ruling
//! or decision updates the model layer. The doc-level rules are
//! recorded in `docs/FILE-TRANSFER-v1.md` §7.4 / §8.3.

use prost::Message;
use qfcore_protocol::file_transfer::{
    chunk_data, FileReceiver, Manifest, CHUNK_SIZE,
};
use qfcore_protocol::frame::{FrameError, RejectLayer};
use qfcore_protocol::proto::generated::{
    Envelope, Error as ProtoError, Handshake,
};
use qfcore_protocol::proto::{
    decode_trusted_frame, encode_frame, error_code_str_to_proto,
    proto_error_code_to_str, TrustedInner,
};
use qfcore_protocol::resume::{ResumeError, ResumeReceiver, ResumeSender};

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8).collect()
}

fn manifest_for(bytes: &[u8], name: &str) -> (Vec<u8>, Manifest) {
    let (file_sha256, chunks) = chunk_data(bytes);
    let manifest = Manifest::new(
        [0xabu8; 16],
        name,
        bytes.len() as u64,
        file_sha256,
        chunks,
    )
    .unwrap();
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
    receiver
        .accept_chunk(1, 0, &bytes[0..CHUNK_SIZE])
        .unwrap();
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
    // duplicate is rejected (DuplicateChunk) and changes nothing.
    // Both halves of the frozen layering must hold at once.
    let dir = std::env::temp_dir()
        .join(format!("qfcore-s06-d01-dup-{}", std::process::id()));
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
    protocol
        .accept_chunk(1, 0, &bytes[..CHUNK_SIZE])
        .unwrap();
    let err = protocol
        .accept_chunk(1, 0, &bytes[..CHUNK_SIZE])
        .expect_err("protocol layer must reject a duplicate chunk");
    assert_eq!(err, ResumeError::DuplicateChunk);
    assert_eq!(protocol.confirmed_count(), 1);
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
}
