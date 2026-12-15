//! Paths the integration head still had to show on a real run:
//! full key matrix through the input gate, a multi-megabyte file
//! with a partial resume, display selection, sysfs panel contract,
//! revocation and lease expiry on every protected operation, and
//! a DiffRle capture loop with measured encode time.
//!
//! None of this is a physical keyboard, SCM, panel, or Windows
//! desktop. Host probes that find nothing are printed as NOT_RUN.

use std::time::Instant;

use qfcore_agent::authz::{authorize, AuthzDeny, ProtectedOp, SessionAuthorization};
use qfcore_agent::capture::{
    probe_connected_drm, select_display, CaptureBackend, MockCaptureBackend,
};
use qfcore_agent::codec::{DiffRleDecoder, DiffRleEncoder, FrameEncoder};
use qfcore_agent::files::{AllowlistPathPolicy, FileService, TransferContext};
use qfcore_agent::input::{key_matrix, InputEvent, InputGate, MockInputBackend, SequencedInput};
use qfcore_agent::privacy::{probe_backlight_dirs, PrivacyLock, PrivacyState, SysfsPanel};
use qfcore_agent::AgentState;
use qfcore_agent::InputBackend;
use qfcore_protocol::file_transfer::{sha256_of, FileReceiver, Manifest};
use qfcore_protocol::Capability;

fn context() -> TransferContext {
    TransferContext {
        account_id: "acct-1".into(),
        device_id: "dev-1".into(),
        session_id: [4u8; 16],
        generation: 1,
        can_read: true,
        can_write: true,
    }
}

#[test]
fn key_matrix_press_and_release_leaves_nothing_held() {
    let keys = key_matrix();
    let mut unique = keys.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), keys.len());
    assert!(keys.len() >= 120, "matrix has {} keys", keys.len());
    let mut gate = InputGate::new(1);
    let mut backend = MockInputBackend::default();
    let mut seq = 1u64;
    for key in &keys {
        for down in [true, false] {
            let input = SequencedInput {
                generation: 1,
                input_seq: seq,
                display: None,
                event: InputEvent::Key { key: *key, down },
            };
            gate.accept(&input).unwrap();
            backend.inject(&input.event).unwrap();
            assert!(gate.confirm(seq));
            seq += 1;
        }
    }
    assert!(backend.pressed_keys.is_empty());
    assert!(qfcore_agent::is_extended_vk(qfcore_agent::KeyCode(0x25)));
    assert!(!qfcore_agent::is_extended_vk(qfcore_agent::KeyCode(
        b'A' as u16
    )));
}

#[test]
fn large_file_download_resume_and_upload_round_trip() {
    let root = std::env::temp_dir().join(format!(
        "qfcore-large-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("down")).unwrap();
    std::fs::create_dir_all(root.join("out")).unwrap();
    let len = 4 * 1024 * 1024 + 137;
    let payload: Vec<u8> = (0..len).map(|i| ((i * 17 + 3) % 256) as u8).collect();
    std::fs::write(root.join("src/big.bin"), &payload).unwrap();

    let mut service = FileService::new(
        AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root)).unwrap(),
    );
    service.set_session_context(context());
    let manifest = service.begin_download("src/big.bin").unwrap();
    assert_eq!(manifest.file_len, len as u64);
    assert!(manifest.chunk_count() > 100, "{}", manifest.chunk_count());

    let mut receiver = FileReceiver::new(manifest.clone(), &root.join("down")).unwrap();
    let mut skipped = Vec::new();
    for index in 0..manifest.chunk_count() {
        if index % 3 == 1 {
            skipped.push(index);
            continue;
        }
        let chunk = service.download_chunk(manifest.transfer_id, index).unwrap();
        assert!(receiver.write_chunk(index, &chunk).unwrap());
    }
    assert_eq!(receiver.confirmed().missing(), skipped);
    for index in skipped {
        let chunk = service.download_chunk(manifest.transfer_id, index).unwrap();
        receiver.write_chunk(index, &chunk).unwrap();
    }
    let hash = receiver.finish().unwrap();
    assert_eq!(hash, sha256_of(&payload));
    assert_eq!(std::fs::read(root.join("down/big.bin")).unwrap(), payload);

    let upload = Manifest::build([9u8; 16], "big.bin", &payload).unwrap();
    let missing = service.begin_upload(upload.clone(), "out").unwrap();
    assert_eq!(missing.len() as u32, upload.chunk_count());
    let first = upload.chunks[0].len as usize;
    service
        .upload_chunk([9u8; 16], 0, &payload[..first])
        .unwrap();
    let rest = service.upload_bitmap([9u8; 16]).unwrap().missing();
    assert!(!rest.contains(&0));
    for index in rest {
        let start = index as usize * 32_768;
        let end = (start + 32_768).min(payload.len());
        service
            .upload_chunk([9u8; 16], index, &payload[start..end])
            .unwrap();
    }
    assert_eq!(
        service.finish_upload([9u8; 16]).unwrap(),
        sha256_of(&payload)
    );
    assert_eq!(std::fs::read(root.join("out/big.bin")).unwrap(), payload);

    service.revoke_all();
    assert!(service.download_chunk(manifest.transfer_id, 0).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn select_display_refuses_unknown_and_capture_round_trips() {
    let mut capture = MockCaptureBackend::new();
    let displays = capture.displays().unwrap();
    assert!(displays.len() >= 2);
    let primary = select_display(&displays, None).unwrap();
    let second = select_display(&displays, Some(displays[1].id)).unwrap();
    assert_ne!(primary, second);
    assert!(select_display(&displays, Some(qfcore_agent::capture::DisplayId(99))).is_err());
    let frame = capture.capture(second, 0).unwrap();
    let mut encoder = DiffRleEncoder::new();
    let mut decoder = DiffRleDecoder::new();
    let encoded = encoder.encode(&frame).unwrap();
    assert!(encoded.keyframe);
    assert_eq!(decoder.decode(&encoded).unwrap(), frame.packed_bgra());
    let again = capture.capture(second, 33).unwrap();
    let delta = encoder.encode(&again).unwrap();
    assert!(!delta.keyframe);
    assert_eq!(decoder.decode(&delta).unwrap(), again.packed_bgra());

    let mut samples = Vec::new();
    for i in 0..24u64 {
        let raw = capture.capture(primary, i * 33).unwrap();
        let start = Instant::now();
        let encoded = encoder.encode(&raw).unwrap();
        let pixels = decoder.decode(&encoded).unwrap();
        samples.push(start.elapsed().as_micros());
        assert_eq!(pixels.len(), raw.packed_bgra().len());
    }
    samples.sort_unstable();
    let p50 = samples[samples.len() / 2];
    let p95 = samples[samples.len() * 95 / 100];
    eprintln!(
        "closeout frame_loop display={second} samples={} p50_us={p50} p95_us={p95} drm={:?}",
        samples.len(),
        probe_connected_drm()
    );
    assert!(p95 < 2_000_000, "p95 {p95} us");
}

#[test]
fn sysfs_panel_off_on_round_trip_and_host_probe_is_read_only() {
    let dir = std::env::temp_dir().join(format!(
        "qfcore-panel-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("brightness"), "180\n").unwrap();
    std::fs::write(dir.join("max_brightness"), "255\n").unwrap();
    let panel = SysfsPanel::open(&dir).unwrap();
    let mut lock = PrivacyLock::new(panel);
    assert_eq!(lock.on_session_start(true).unwrap(), PrivacyState::Locked);
    assert_eq!(
        std::fs::read_to_string(dir.join("brightness"))
            .unwrap()
            .trim(),
        "0"
    );
    assert_eq!(lock.on_session_end().unwrap(), PrivacyState::Unlocked);
    assert_eq!(
        std::fs::read_to_string(dir.join("brightness"))
            .unwrap()
            .trim(),
        "180"
    );
    let _ = std::fs::remove_dir_all(&dir);

    let host = probe_backlight_dirs();
    for path in &host {
        let before = std::fs::read_to_string(path.join("brightness")).unwrap();
        let _ = probe_backlight_dirs();
        let after = std::fs::read_to_string(path.join("brightness")).unwrap();
        assert_eq!(before, after, "probe must not change {}", path.display());
    }
    eprintln!(
        "closeout backlight_probe count={} physical_blank={}",
        host.len(),
        if host.is_empty() {
            "NOT_RUN"
        } else {
            "READ_ONLY"
        }
    );
}

#[test]
fn revoke_and_lease_expiry_deny_every_protected_op() {
    let ops = [
        ProtectedOp::ViewDesktop,
        ProtectedOp::Keyboard,
        ProtectedOp::Pointer,
        ProtectedOp::FileRead,
        ProtectedOp::FileWrite,
        ProtectedOp::ClipboardRead,
        ProtectedOp::ClipboardWrite,
        ProtectedOp::AudioListen,
        ProtectedOp::Recover,
    ];
    let granted: Vec<Capability> = Capability::ALL
        .into_iter()
        .filter(|c| c.is_grantable_in_v1())
        .collect();
    let mut auth = SessionAuthorization::pending([1u8; 16], 1, 5_000, false);
    auth.activate(granted);
    for op in ops {
        if op == ProtectedOp::Recover {
            continue;
        }
        authorize(AgentState::InSession, Some(&auth), op, Some(1), 1_000).unwrap();
    }
    auth.revoked = true;
    for op in ops {
        let (state, generation) = if op == ProtectedOp::Recover {
            (AgentState::TransportLost, Some(2))
        } else {
            (AgentState::InSession, Some(1))
        };
        assert_eq!(
            authorize(state, Some(&auth), op, generation, 1_000).unwrap_err(),
            AuthzDeny::Revoked,
            "{op:?}"
        );
    }
    auth.revoked = false;
    for op in ops {
        let (state, generation) = if op == ProtectedOp::Recover {
            (AgentState::TransportLost, Some(2))
        } else {
            (AgentState::InSession, Some(1))
        };
        assert_eq!(
            authorize(state, Some(&auth), op, generation, 5_000).unwrap_err(),
            AuthzDeny::LeaseExpired,
            "{op:?}"
        );
    }
}
