//! Agent integration tests on mock backends (Linux): desktop-loop
//! frame flow, input landing, file round-trip + resume, privacy-lock
//! transitions, disconnect-without-replay.

use std::path::{Path, PathBuf};

use qfcore_agent::capture::DisplayId;
use qfcore_agent::capture::{CaptureBackend, FrameRateLimiter, MockCaptureBackend};
use qfcore_agent::codec::{DiffRleDecoder, DiffRleEncoder};
use qfcore_agent::files::{AllowlistPathPolicy, FileRequest, FileResponse, FileService};
use qfcore_agent::input::{InputEvent, KeyCode, MockInputBackend, MouseButton, SequencedInput};
use qfcore_agent::privacy::{MockScreenPower, PrivacyLock, PrivacyState};
use qfcore_agent::{Agent, AgentConfig, AgentState};
use qfcore_protocol::file_transfer::Manifest;

fn temp_root(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("qfcore-agent-test-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

fn make_agent(
    root: &Path,
) -> Agent<MockCaptureBackend, MockInputBackend, DiffRleEncoder, MockScreenPower, AllowlistPathPolicy>
{
    let mut config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "test-device");
    config.fps = 30;
    Agent::new(
        config,
        MockCaptureBackend::new(),
        MockInputBackend::default(),
        DiffRleEncoder::new(),
        PrivacyLock::new(MockScreenPower::default()),
        FileService::new(
            AllowlistPathPolicy::new(&[root.to_path_buf()], &[root.to_path_buf()]).unwrap(),
        ),
    )
    .unwrap()
}

#[test]
fn desktop_loop_frame_flow_is_pixel_exact_and_rate_limited() {
    let root = temp_root("frames");
    let mut agent = make_agent(&root);
    agent.register().unwrap();
    agent.accept_session(1, false).unwrap();

    let mut decoder = DiffRleDecoder::new();
    let mut capture = MockCaptureBackend::new();
    let mut seqs = Vec::new();
    // 30 fps => 33 ms interval; ticks at 0/33/66/99 produce frames,
    // the tick at 100 does not (next due 132).
    for now in [0u64, 33, 66, 99] {
        let frame = agent.pump_frame(now).unwrap().expect("frame due");
        seqs.push(frame.frame_seq);
        let decoded = decoder.decode(&frame).unwrap();
        let expected = capture.capture(DisplayId(0), now).unwrap().packed_bgra();
        assert_eq!(decoded, expected, "frame {now} must round-trip exactly");
        if frame.frame_seq == 0 {
            assert!(frame.keyframe, "first frame is a keyframe");
        } else {
            assert!(!frame.keyframe, "later frames are deltas");
            assert!(
                frame.payload.len() < decoded.len() / 4,
                "static desktop delta should compress: {} vs {}",
                frame.payload.len(),
                decoded.len()
            );
        }
    }
    assert_eq!(seqs, vec![0, 1, 2, 3]);
    assert!(agent.pump_frame(100).unwrap().is_none(), "rate limited");
    assert_eq!(agent.frames_sent(), 4);
}

#[test]
fn frame_rate_limiter_never_bursts() {
    let mut limiter = FrameRateLimiter::new(30).unwrap();
    assert!(limiter.try_acquire(0));
    assert!(!limiter.try_acquire(10));
    // Late caller: one frame, next slot anchored at now (no credit).
    assert!(limiter.try_acquire(10_000));
    assert!(!limiter.try_acquire(10_001));
    assert!(limiter.try_acquire(10_033));
    assert!(FrameRateLimiter::new(0).is_err());
    assert!(FrameRateLimiter::new(241).is_err());
}

#[test]
fn input_lands_in_order_and_rejections_do_not_inject() {
    let root = temp_root("input");
    let mut agent = make_agent(&root);
    agent.register().unwrap();
    agent.accept_session(1, false).unwrap();

    agent
        .handle_input(SequencedInput {
            generation: 1,
            input_seq: 1,
            event: InputEvent::MouseMove { x: 120, y: 45 },
        })
        .unwrap();
    agent
        .handle_input(SequencedInput {
            generation: 1,
            input_seq: 2,
            event: InputEvent::MouseButton {
                button: MouseButton::Left,
                down: true,
            },
        })
        .unwrap();
    agent
        .handle_input(SequencedInput {
            generation: 1,
            input_seq: 3,
            event: InputEvent::Combo {
                keys: vec![KeyCode::CONTROL, KeyCode::letter('C')],
            },
        })
        .unwrap();
    assert_eq!(agent.input_backend().pointer, (120, 45));
    assert_eq!(agent.input_backend().events.len(), 3);
    assert!(
        agent.input_backend().pressed_keys.is_empty(),
        "combo releases"
    );
    assert!(agent.input_backend().pressed_buttons.contains("left"));

    // Sequence gap and old generation are rejected without injecting.
    assert!(agent
        .handle_input(SequencedInput {
            generation: 1,
            input_seq: 5,
            event: InputEvent::MouseMove { x: 0, y: 0 },
        })
        .is_err());
    assert!(agent
        .handle_input(SequencedInput {
            generation: 0,
            input_seq: 4,
            event: InputEvent::MouseMove { x: 0, y: 0 },
        })
        .is_err());
    assert_eq!(agent.input_backend().events.len(), 3);
    assert_eq!(agent.input_backend().pointer, (120, 45));
}

#[test]
fn disconnect_drops_unconfirmed_and_recovery_never_replays() {
    let root = temp_root("recovery");
    let mut agent = make_agent(&root);
    agent.register().unwrap();
    agent.accept_session(1, true).unwrap();
    assert_eq!(agent.privacy().state(), PrivacyState::Locked);
    assert!(!agent.privacy().screen().on, "panel off while locked");

    // Two inputs accepted+injected+confirmed; then simulate an
    // accepted-but-unconfirmed input by driving the gate through a
    // second agent path: accept seq 3 via handle_input confirms it,
    // so instead verify drop counting at gate level in the same flow:
    for seq in 1..=2u64 {
        agent
            .handle_input(SequencedInput {
                generation: 1,
                input_seq: seq,
                event: InputEvent::Key {
                    key: KeyCode::SHIFT,
                    down: true,
                },
            })
            .unwrap();
    }
    let dropped = agent.on_transport_lost();
    assert_eq!(dropped, 0, "confirmed inputs are not dropped");
    assert_eq!(agent.state(), AgentState::TransportLost);
    assert!(
        agent.input_backend().pressed_keys.is_empty(),
        "keys released on transport loss"
    );
    // Input during transport loss is refused.
    assert!(agent
        .handle_input(SequencedInput {
            generation: 1,
            input_seq: 3,
            event: InputEvent::MouseMove { x: 1, y: 1 },
        })
        .is_err());

    agent.on_recovered(2).unwrap();
    assert_eq!(agent.state(), AgentState::InSession);
    // Old-generation input (the would-be replay) is rejected...
    assert!(agent
        .handle_input(SequencedInput {
            generation: 1,
            input_seq: 3,
            event: InputEvent::MouseMove { x: 1, y: 1 },
        })
        .is_err());
    // ...and the new generation restarts at seq 1.
    agent
        .handle_input(SequencedInput {
            generation: 2,
            input_seq: 1,
            event: InputEvent::MouseMove { x: 9, y: 9 },
        })
        .unwrap();
    assert_eq!(agent.input_backend().pointer, (9, 9));
    // First frame after recovery is a keyframe with seq 0.
    let frame = agent.pump_frame(0).unwrap().expect("frame due");
    assert!(frame.keyframe);
    assert_eq!(frame.frame_seq, 0);
    // Lock survived recovery (panel still off, state reconciled).
    assert_eq!(agent.privacy().state(), PrivacyState::Locked);
    assert!(!agent.privacy().screen().on);

    agent.end_session().unwrap();
    assert_eq!(agent.privacy().state(), PrivacyState::Unlocked);
    assert!(agent.privacy().screen().on, "panel restored at session end");
}

#[test]
fn gate_counts_dropped_unconfirmed() {
    use qfcore_agent::input::InputGate;
    let mut gate = InputGate::new(1);
    for seq in 1..=3u64 {
        gate.accept(&SequencedInput {
            generation: 1,
            input_seq: seq,
            event: InputEvent::MouseMove { x: 0, y: 0 },
        })
        .unwrap();
    }
    assert!(gate.confirm(1));
    assert_eq!(gate.on_transport_lost(), 2, "seq 2,3 unconfirmed");
    assert_eq!(gate.dropped_unconfirmed_total(), 2);
    gate.on_recovered(2).unwrap();
    assert_eq!(gate.expected_seq(), 1);
    assert_eq!(gate.unconfirmed_count(), 0);
}

#[test]
fn privacy_lock_transitions_and_fail_closed() {
    let mut lock = PrivacyLock::new(MockScreenPower::default());
    // No session: remote operation refused.
    assert!(lock.lock().is_err());
    assert_eq!(lock.state(), PrivacyState::Unlocked);

    lock.on_session_start(true).unwrap();
    assert_eq!(lock.state(), PrivacyState::Locked);
    assert!(!lock.screen().on);
    lock.unlock().unwrap();
    assert_eq!(lock.state(), PrivacyState::Unlocked);
    assert!(lock.screen().on);
    lock.lock().unwrap();
    assert_eq!(lock.state(), PrivacyState::Locked);

    // External wake drift: panel turned on behind our back.
    lock.screen_mut().on = true;
    lock.reconcile().unwrap();
    assert_eq!(lock.state(), PrivacyState::Locked);
    assert!(!lock.screen().on, "reconcile re-blanks the panel");

    lock.on_session_end().unwrap();
    assert_eq!(lock.state(), PrivacyState::Unlocked);
    assert!(lock.screen().on);

    // Hardware failure while locking: Faulted, error surfaces.
    let mut lock = PrivacyLock::new(MockScreenPower::default());
    lock.screen_mut().fail_next = true;
    assert!(lock.on_session_start(true).is_err());
    assert_eq!(lock.state(), PrivacyState::Faulted);
    assert!(!lock.is_locked(), "faulted is never claimed locked");
}

#[test]
fn file_round_trip_list_download_upload_resume() {
    let root = temp_root("files");
    std::fs::create_dir(root.join("sub")).unwrap();
    let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(root.join("sub/data.bin"), &payload).unwrap();
    std::fs::write(root.join("note.txt"), b"hello").unwrap();

    let mut service = FileService::new(
        AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root)).unwrap(),
    );

    // List.
    match service
        .handle(FileRequest::ListDir { path: ".".into() })
        .unwrap()
    {
        FileResponse::Listing(entries) => {
            let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
            assert_eq!(names, vec!["note.txt", "sub"]);
        }
        other => panic!("unexpected {other:?}"),
    }

    // Download: manifest + chunks reassemble to the original bytes.
    let manifest = match service
        .handle(FileRequest::Download {
            path: "sub/data.bin".into(),
        })
        .unwrap()
    {
        FileResponse::DownloadManifest(m) => m,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(manifest.file_len, payload.len() as u64);
    let mut reassembled = Vec::new();
    for index in 0..manifest.chunk_count() {
        reassembled.extend(service.download_chunk(manifest.transfer_id, index).unwrap());
    }
    assert_eq!(reassembled, payload);
    assert!(service
        .download_chunk(manifest.transfer_id, manifest.chunk_count())
        .is_err());

    // Upload with resume: send chunk 0, re-begin (missing excludes
    // 0), send the rest out of order, finish, bytes match.
    let upload_data: Vec<u8> = (0..70_000u32).map(|i| (255 - (i % 256)) as u8).collect();
    let up_manifest = Manifest::build([7u8; 16], "up.bin", &upload_data).unwrap();
    let missing = match service
        .handle(FileRequest::UploadBegin {
            manifest: up_manifest.clone(),
            dest_dir: "sub".into(),
        })
        .unwrap()
    {
        FileResponse::UploadMissing(m) => m,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(missing.len() as u32, up_manifest.chunk_count());
    let chunk = |i: u32| {
        let start = i as usize * 32_768;
        let end = (start + 32_768).min(upload_data.len());
        upload_data[start..end].to_vec()
    };
    service
        .handle(FileRequest::UploadChunk {
            transfer_id: [7u8; 16],
            index: 0,
            data: chunk(0),
        })
        .unwrap();
    let missing = match service
        .handle(FileRequest::UploadBegin {
            manifest: up_manifest.clone(),
            dest_dir: "sub".into(),
        })
        .unwrap()
    {
        FileResponse::UploadMissing(m) => m,
        other => panic!("unexpected {other:?}"),
    };
    assert!(!missing.contains(&0), "resume must not re-ask chunk 0");
    for index in missing.iter().rev() {
        service
            .handle(FileRequest::UploadChunk {
                transfer_id: [7u8; 16],
                index: *index,
                data: chunk(*index),
            })
            .unwrap();
    }
    match service
        .handle(FileRequest::UploadFinish {
            transfer_id: [7u8; 16],
        })
        .unwrap()
    {
        FileResponse::UploadFinished { file_sha256 } => {
            assert_eq!(file_sha256, up_manifest.file_sha256);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(std::fs::read(root.join("sub/up.bin")).unwrap(), upload_data);

    // Corrupt chunk is rejected by hash.
    let bad_manifest = Manifest::build([8u8; 16], "bad.bin", b"abc").unwrap();
    service
        .handle(FileRequest::UploadBegin {
            manifest: bad_manifest,
            dest_dir: ".".into(),
        })
        .unwrap();
    assert!(service
        .handle(FileRequest::UploadChunk {
            transfer_id: [8u8; 16],
            index: 0,
            data: b"xyz".to_vec(),
        })
        .is_err());
    service
        .handle(FileRequest::UploadCancel {
            transfer_id: [8u8; 16],
        })
        .unwrap();
    assert!(!root.join("bad.bin").exists());
}

#[test]
fn path_traversal_and_symlink_escape_rejected() {
    let root = temp_root("paths");
    std::fs::write(root.join("inside.txt"), b"x").unwrap();
    let outside = temp_root("outside");
    std::fs::write(outside.join("secret.txt"), b"s").unwrap();

    let mut service = FileService::new(
        AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root)).unwrap(),
    );
    for evil in [
        "../outside/secret.txt",
        "sub/../../etc/passwd",
        "/etc/passwd",
    ] {
        assert!(
            service
                .handle(FileRequest::Download {
                    path: evil.to_string(),
                })
                .is_err(),
            "{evil} must be rejected"
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        assert!(
            service
                .handle(FileRequest::Download {
                    path: "link/secret.txt".into(),
                })
                .is_err(),
            "symlink escape must be rejected"
        );
        assert!(
            service
                .handle(FileRequest::ListDir {
                    path: "link".into(),
                })
                .is_err(),
            "symlink dir escape must be rejected"
        );
    }
    // Legitimate path still works.
    assert!(service
        .handle(FileRequest::Download {
            path: "./inside.txt".into(),
        })
        .is_ok());
}

#[test]
fn cleanup_partial_failure_retains_responsibilities_and_retries_only_failed() {
    use qfcore_agent::{CleanupItem, CleanupStatus};

    let root = temp_root("cleanup-partial");
    std::fs::write(root.join("a.txt"), b"hello").unwrap();
    let mut agent = make_agent(&root);
    agent.register().unwrap();
    agent.accept_session(1, true).unwrap();
    assert!(!agent.privacy().screen().on, "panel off while locked");
    // Press a key and open a download transfer.
    agent
        .handle_input(SequencedInput {
            generation: 1,
            input_seq: 1,
            event: InputEvent::Key {
                key: KeyCode(0x41),
                down: true,
            },
        })
        .unwrap();
    agent
        .handle_file(FileRequest::Download {
            path: "a.txt".into(),
        })
        .unwrap();
    assert_eq!(agent.files_mut().active_transfers(), 1);

    // Inject failures into input release and privacy restore;
    // file cancel must still run (no early-return responsibility loss).
    agent.input_backend_mut().fail_next_release = true;
    agent.privacy_mut().screen_mut().fail_next = true;
    let err = agent.end_session().unwrap_err();
    assert_eq!(err.reason(), "CLEANUP");
    assert_eq!(agent.state(), AgentState::Closing);
    let report = agent.cleanup_report().expect("ledger retained").clone();
    assert!(matches!(
        report.status(CleanupItem::InputRelease),
        Some(CleanupStatus::Failed { .. })
    ));
    assert!(matches!(
        report.status(CleanupItem::PrivacyRestore),
        Some(CleanupStatus::Failed { .. })
    ));
    assert_eq!(
        report.status(CleanupItem::FileCancel),
        Some(&CleanupStatus::Done),
        "file cancel ran despite earlier failures"
    );
    assert_eq!(agent.files_mut().active_transfers(), 0);
    assert!(
        !agent.input_backend().pressed_keys.is_empty(),
        "key still pressed: release responsibility retained"
    );
    assert!(!agent.privacy().screen().on, "panel still off");

    // New operations and new sessions stop immediately while Closing.
    assert!(agent.pump_frame(0).is_err());
    assert!(agent.accept_session(2, false).is_err());

    // Retry completes only the failed items; file cancel (Done)
    // does not repeat, input release is re-attempted exactly once.
    let release_calls = agent.input_backend().release_all_calls;
    let report = agent.retry_cleanup().unwrap();
    assert!(report.all_done());
    assert_eq!(agent.state(), AgentState::Registered);
    assert_eq!(agent.input_backend().release_all_calls, release_calls + 1);
    assert!(agent.input_backend().pressed_keys.is_empty());
    assert!(agent.privacy().screen().on, "panel restored on retry");
    assert_eq!(agent.privacy().state(), PrivacyState::Unlocked);

    // A following session works normally.
    agent.accept_session(2, false).unwrap();
    agent.end_session().unwrap();
    assert_eq!(agent.state(), AgentState::Registered);
}
