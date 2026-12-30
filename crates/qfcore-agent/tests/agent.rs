//! Agent integration tests on mock backends (Linux): desktop-loop
//! frame flow, input landing, file round-trip + resume, privacy-lock
//! transitions, disconnect-without-replay.

use std::path::{Path, PathBuf};

use qfcore_agent::capture::DisplayId;
use qfcore_agent::capture::{CaptureBackend, FrameRateLimiter, MockCaptureBackend};
use qfcore_agent::codec::{DiffRleDecoder, DiffRleEncoder};
use qfcore_agent::files::{
    AllowlistPathPolicy, FileRequest, FileResponse, FileService, TransferContext,
};
use qfcore_agent::input::{InputEvent, KeyCode, MockInputBackend, MouseButton, SequencedInput};
use qfcore_agent::privacy::{MockScreenPower, PrivacyLock, PrivacyState};
use qfcore_agent::{Agent, AgentConfig, AgentState};
use qfcore_protocol::Capability;

const ALL_CAPS: [Capability; 7] = [
    Capability::ViewDesktop,
    Capability::InputKeyboard,
    Capability::InputPointer,
    Capability::ClipboardRead,
    Capability::ClipboardWrite,
    Capability::FileRead,
    Capability::FileWrite,
];

/// Accept + handshake-authorize at t=0 with every grantable cap.
fn accept_authorized(
    agent: &mut Agent<
        MockCaptureBackend,
        MockInputBackend,
        DiffRleEncoder,
        MockScreenPower,
        AllowlistPathPolicy,
        qfcore_agent::MockClipboard,
    >,
    generation: u64,
    lock_required: bool,
) {
    agent
        .accept_session([1; 16], generation, lock_required, 30_000, 0)
        .unwrap();
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
}
use qfcore_protocol::file_transfer::Manifest;

fn temp_root(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("qfcore-agent-test-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

/// Create a symlink on Unix or Windows (file vs dir matters on
/// Windows). Windows creation needs privilege/developer mode;
/// failure is a hard test failure, never a silent skip.
#[cfg(any(unix, windows))]
fn make_symlink(target: &Path, link: &Path, is_dir: bool) {
    #[cfg(unix)]
    {
        let _ = is_dir;
        std::os::unix::fs::symlink(target, link).unwrap();
    }
    #[cfg(windows)]
    {
        if is_dir {
            std::os::windows::fs::symlink_dir(target, link).unwrap();
        } else {
            std::os::windows::fs::symlink_file(target, link).unwrap();
        }
    }
}

fn test_context(session: u8, generation: u64) -> TransferContext {
    TransferContext {
        account_id: "acct-1".into(),
        device_id: "test-device".into(),
        session_id: [session; 16],
        generation,
        can_read: true,
        can_write: true,
    }
}

fn make_agent(
    root: &Path,
) -> Agent<
    MockCaptureBackend,
    MockInputBackend,
    DiffRleEncoder,
    MockScreenPower,
    AllowlistPathPolicy,
    qfcore_agent::MockClipboard,
> {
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
        qfcore_agent::MockClipboard::new(),
    )
    .unwrap()
}

#[test]
fn desktop_loop_frame_flow_is_pixel_exact_and_rate_limited() {
    let root = temp_root("frames");
    let mut agent = make_agent(&root);
    agent.register().unwrap();
    accept_authorized(&mut agent, 1, false);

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
    accept_authorized(&mut agent, 1, false);

    agent
        .handle_input(
            SequencedInput {
                generation: 1,
                input_seq: 1,
                display: None,
                event: InputEvent::MouseMove { x: 120, y: 45 },
            },
            0,
        )
        .unwrap();
    agent
        .handle_input(
            SequencedInput {
                generation: 1,
                input_seq: 2,
                display: None,
                event: InputEvent::MouseButton {
                    x: 120,
                    y: 45,
                    button: MouseButton::Left,
                    down: true,
                },
            },
            0,
        )
        .unwrap();
    agent
        .handle_input(
            SequencedInput {
                generation: 1,
                input_seq: 3,
                display: None,
                event: InputEvent::Combo {
                    keys: vec![KeyCode::CONTROL, KeyCode::letter('C')],
                },
            },
            0,
        )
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
        .handle_input(
            SequencedInput {
                generation: 1,
                input_seq: 5,
                display: None,
                event: InputEvent::MouseMove { x: 0, y: 0 },
            },
            0
        )
        .is_err());
    assert!(agent
        .handle_input(
            SequencedInput {
                generation: 0,
                input_seq: 4,
                display: None,
                event: InputEvent::MouseMove { x: 0, y: 0 },
            },
            0
        )
        .is_err());
    assert_eq!(agent.input_backend().events.len(), 3);
    assert_eq!(agent.input_backend().pointer, (120, 45));
}

#[test]
fn disconnect_drops_unconfirmed_and_recovery_never_replays() {
    let root = temp_root("recovery");
    let mut agent = make_agent(&root);
    agent.register().unwrap();
    accept_authorized(&mut agent, 1, true);
    assert_eq!(agent.privacy().state(), PrivacyState::Locked);
    assert!(!agent.privacy().screen().on, "panel off while locked");

    // Two inputs accepted+injected+confirmed; then simulate an
    // accepted-but-unconfirmed input by driving the gate through a
    // second agent path: accept seq 3 via handle_input confirms it,
    // so instead verify drop counting at gate level in the same flow:
    for seq in 1..=2u64 {
        agent
            .handle_input(
                SequencedInput {
                    generation: 1,
                    input_seq: seq,
                    display: None,
                    event: InputEvent::Key {
                        key: KeyCode::SHIFT,
                        down: true,
                    },
                },
                0,
            )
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
        .handle_input(
            SequencedInput {
                generation: 1,
                input_seq: 3,
                display: None,
                event: InputEvent::MouseMove { x: 1, y: 1 },
            },
            0
        )
        .is_err());

    // Recovery offer carries the same lock_required=true (A-05).
    agent.on_recovered(2, true, 30_000, 0).unwrap();
    assert_eq!(agent.state(), AgentState::InSession);
    // Fresh handshake verifies before anything executes again.
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    // Old-generation input (the would-be replay) is rejected...
    assert!(agent
        .handle_input(
            SequencedInput {
                generation: 1,
                input_seq: 3,
                display: None,
                event: InputEvent::MouseMove { x: 1, y: 1 },
            },
            0
        )
        .is_err());
    // ...and the new generation restarts at seq 1.
    agent
        .handle_input(
            SequencedInput {
                generation: 2,
                input_seq: 1,
                display: None,
                event: InputEvent::MouseMove { x: 9, y: 9 },
            },
            0,
        )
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
            display: None,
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

    // Hardware failure while locking: error surfaces, the start
    // rolls back (A-04: no session, panel restored, never
    // claimed locked) and a retry succeeds instead of bricking.
    let mut lock = PrivacyLock::new(MockScreenPower::default());
    lock.screen_mut().fail_next = true;
    assert!(lock.on_session_start(true).is_err());
    assert!(!lock.is_locked(), "failed engage is never claimed locked");
    assert!(!lock.session_active());
    assert!(lock.screen().on);
    lock.on_session_start(true).unwrap();
    assert_eq!(lock.state(), PrivacyState::Locked);
    lock.on_session_end().unwrap();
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
    service.set_session_context(test_context(1, 1));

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
    service.set_session_context(test_context(1, 1));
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
    #[cfg(any(unix, windows))]
    {
        make_symlink(&outside, &root.join("link"), true);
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
    accept_authorized(&mut agent, 1, true);
    assert!(!agent.privacy().screen().on, "panel off while locked");
    // Press a key and open a download transfer.
    agent.files_mut().set_session_context(test_context(1, 1));
    agent
        .handle_input(
            SequencedInput {
                generation: 1,
                input_seq: 1,
                display: None,
                event: InputEvent::Key {
                    key: KeyCode(0x41),
                    down: true,
                },
            },
            0,
        )
        .unwrap();
    agent
        .handle_file(
            FileRequest::Download {
                path: "a.txt".into(),
            },
            0,
        )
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
    assert!(agent.accept_session([2; 16], 2, false, 30_000, 0).is_err());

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
    accept_authorized(&mut agent, 2, false);
    agent.end_session().unwrap();
    assert_eq!(agent.state(), AgentState::Registered);
}

#[test]
fn file_service_requires_context_and_separates_read_write() {
    let root = temp_root("ctx");
    std::fs::write(root.join("a.txt"), b"hello").unwrap();
    let mut service = FileService::new(
        AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root)).unwrap(),
    );
    // No authorized session context: everything denied.
    assert!(service
        .handle(FileRequest::Download {
            path: "a.txt".into()
        })
        .is_err());
    // Read-only grant: download works, upload denied.
    let mut ctx = test_context(1, 1);
    ctx.can_write = false;
    service.set_session_context(ctx);
    assert!(service
        .handle(FileRequest::Download {
            path: "a.txt".into()
        })
        .is_ok());
    let manifest = Manifest::build([21u8; 16], "up.bin", b"data").unwrap();
    assert!(service
        .handle(FileRequest::UploadBegin {
            manifest,
            dest_dir: ".".into()
        })
        .is_err());
}

#[test]
fn upload_resume_binding_mismatch_and_terminal_states_rejected() {
    let root = temp_root("binding");
    std::fs::create_dir(root.join("sub")).unwrap();
    let data: Vec<u8> = (0..70_000u32).map(|i| (i % 253) as u8).collect();
    let manifest = Manifest::build([31u8; 16], "up.bin", &data).unwrap();
    let chunk0 = data[..32_768].to_vec();
    let mut service = FileService::new(
        AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root)).unwrap(),
    );
    service.set_session_context(test_context(1, 1));
    service
        .handle(FileRequest::UploadBegin {
            manifest: manifest.clone(),
            dest_dir: "sub".into(),
        })
        .unwrap();
    service
        .handle(FileRequest::UploadChunk {
            transfer_id: [31u8; 16],
            index: 0,
            data: chunk0,
        })
        .unwrap();
    // Same binding resume: chunk 0 not re-asked (re-verified).
    match service
        .handle(FileRequest::UploadBegin {
            manifest: manifest.clone(),
            dest_dir: "sub".into(),
        })
        .unwrap()
    {
        FileResponse::UploadMissing(missing) => assert!(!missing.contains(&0)),
        other => panic!("unexpected {other:?}"),
    }
    // Changed target directory: resume refused, state untouched.
    assert!(service
        .handle(FileRequest::UploadBegin {
            manifest: manifest.clone(),
            dest_dir: ".".into(),
        })
        .is_err());
    // Changed manifest under same id: refused.
    let other = Manifest::build([31u8; 16], "up.bin", b"different").unwrap();
    assert!(service
        .handle(FileRequest::UploadBegin {
            manifest: other,
            dest_dir: "sub".into(),
        })
        .is_err());
    // Session change terminates the transfer: temp removed, and
    // resuming the same id in the new session is refused.
    service.set_session_context(test_context(2, 1));
    assert_eq!(service.active_transfers(), 0);
    assert!(!root.join("sub/up.bin").exists());
    assert!(service
        .handle(FileRequest::UploadBegin {
            manifest: manifest.clone(),
            dest_dir: "sub".into(),
        })
        .is_err());
    // Cancel is terminal too.
    let manifest2 = Manifest::build([32u8; 16], "up2.bin", &data).unwrap();
    service
        .handle(FileRequest::UploadBegin {
            manifest: manifest2.clone(),
            dest_dir: "sub".into(),
        })
        .unwrap();
    service
        .handle(FileRequest::UploadCancel {
            transfer_id: [32u8; 16],
        })
        .unwrap();
    assert!(service
        .handle(FileRequest::UploadBegin {
            manifest: manifest2,
            dest_dir: "sub".into(),
        })
        .is_err());
    // Revocation terminates and withdraws grants.
    let manifest3 = Manifest::build([33u8; 16], "up3.bin", &data).unwrap();
    service
        .handle(FileRequest::UploadBegin {
            manifest: manifest3.clone(),
            dest_dir: "sub".into(),
        })
        .unwrap();
    service.revoke_all();
    assert_eq!(service.active_transfers(), 0);
    assert!(service
        .handle(FileRequest::UploadBegin {
            manifest: manifest3,
            dest_dir: "sub".into(),
        })
        .is_err());
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn download_source_swapped_after_begin_denied() {
    let root = temp_root("dl-swap");
    std::fs::write(root.join("a.bin"), vec![7u8; 70_000]).unwrap();
    let mut service = FileService::new(
        AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root)).unwrap(),
    );
    service.set_session_context(test_context(1, 1));
    let manifest = match service
        .handle(FileRequest::Download {
            path: "a.bin".into(),
        })
        .unwrap()
    {
        FileResponse::DownloadManifest(m) => m,
        other => panic!("unexpected {other:?}"),
    };
    assert!(service.download_chunk(manifest.transfer_id, 0).is_ok());
    // Replace the source object after authorization.
    std::fs::rename(root.join("a.bin"), root.join("orig.bin")).unwrap();
    std::fs::write(root.join("a.bin"), vec![9u8; 70_000]).unwrap();
    assert!(service.download_chunk(manifest.transfer_id, 1).is_err());
    assert_eq!(service.active_transfers(), 0, "transfer terminated");
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn listing_does_not_disclose_escaping_symlink_metadata() {
    let root = temp_root("list-link");
    let outside = temp_root("list-outside");
    std::fs::write(outside.join("secret.bin"), vec![1u8; 12345]).unwrap();
    std::fs::write(root.join("inside.txt"), b"x").unwrap();
    make_symlink(&outside.join("secret.bin"), &root.join("escape.bin"), false);
    let mut service = FileService::new(
        AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root)).unwrap(),
    );
    service.set_session_context(test_context(1, 1));
    match service
        .handle(FileRequest::ListDir { path: ".".into() })
        .unwrap()
    {
        FileResponse::Listing(entries) => {
            let escape = entries.iter().find(|e| e.name == "escape.bin").unwrap();
            assert!(!escape.is_dir);
            assert_eq!(escape.len, 0, "outside length must not leak");
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn finished_and_cancelled_transfer_ids_are_tombstoned() {
    // B-06: success paths (finish_upload / finish_download) and
    // cancel_all_transfers must tombstone ids exactly like the
    // failure/cancel paths — a terminated id can never re-bind.
    let root = temp_root("tombstone");
    std::fs::write(root.join("a.txt"), b"hello").unwrap();
    let mut service = FileService::new(
        AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root)).unwrap(),
    );
    service.set_session_context(test_context(1, 1));

    // finish_upload success -> same id refused on re-begin.
    let data = b"payload".to_vec();
    let manifest = Manifest::build([41u8; 16], "up.bin", &data).unwrap();
    service
        .handle(FileRequest::UploadBegin {
            manifest: manifest.clone(),
            dest_dir: ".".into(),
        })
        .unwrap();
    service
        .handle(FileRequest::UploadChunk {
            transfer_id: [41u8; 16],
            index: 0,
            data: data.clone(),
        })
        .unwrap();
    let finished = service
        .handle(FileRequest::UploadFinish {
            transfer_id: [41u8; 16],
        })
        .unwrap();
    // B-15: duplicate finish (lost ack) and re-begin of the
    // identical finished transfer are idempotent, not terminal
    // errors; re-binding the id to different data stays refused.
    assert_eq!(
        service
            .handle(FileRequest::UploadFinish {
                transfer_id: [41u8; 16],
            })
            .unwrap(),
        finished
    );
    match service
        .handle(FileRequest::UploadBegin {
            manifest: manifest.clone(),
            dest_dir: ".".into(),
        })
        .unwrap()
    {
        FileResponse::UploadMissing(missing) => assert!(missing.is_empty()),
        other => panic!("unexpected {other:?}"),
    }
    let different = Manifest::build([41u8; 16], "other.bin", b"different").unwrap();
    let err = service
        .handle(FileRequest::UploadBegin {
            manifest: different,
            dest_dir: ".".into(),
        })
        .unwrap_err();
    assert_eq!(err.protocol_code(), "FILE_TRANSFER_STATE", "got {err}");
    let _ = manifest;

    // cancel_all_transfers -> upload id refused afterwards.
    let manifest2 = Manifest::build([42u8; 16], "up2.bin", &data).unwrap();
    service
        .handle(FileRequest::UploadBegin {
            manifest: manifest2.clone(),
            dest_dir: ".".into(),
        })
        .unwrap();
    assert_eq!(service.cancel_all_transfers(), 1);
    assert_eq!(service.active_transfers(), 0);
    assert!(service
        .handle(FileRequest::UploadBegin {
            manifest: manifest2,
            dest_dir: ".".into(),
        })
        .is_err());

    // finish_download -> the download id cannot be re-bound as an
    // upload id either.
    let dl = match service
        .handle(FileRequest::Download {
            path: "a.txt".into(),
        })
        .unwrap()
    {
        FileResponse::DownloadManifest(m) => m,
        other => panic!("unexpected {other:?}"),
    };
    service.finish_download(dl.transfer_id);
    let reuse = Manifest::build(dl.transfer_id, "reuse.bin", &data).unwrap();
    assert!(service
        .handle(FileRequest::UploadBegin {
            manifest: reuse,
            dest_dir: ".".into(),
        })
        .is_err());
}

#[test]
fn inject_failure_does_not_consume_input_seq() {
    // B-07: pre-gate rejections leave the seq retryable; an inject
    // failure after gate acceptance must do the same, or the
    // retry desyncs into SEQUENCE_VIOLATION.
    let root = temp_root("inject-retry");
    let mut agent = make_agent(&root);
    agent.register().unwrap();
    accept_authorized(&mut agent, 1, false);
    let input = |seq: u64| SequencedInput {
        generation: 1,
        input_seq: seq,
        display: None,
        event: InputEvent::Key {
            key: KeyCode(0x41),
            down: true,
        },
    };
    agent.handle_input(input(1), 0).unwrap();
    agent.input_backend_mut().fail_next_inject = true;
    let err = agent.handle_input(input(2), 0).unwrap_err();
    assert_eq!(err.protocol_code(), "INPUT_NOT_READY", "got {err}");
    // Same seq retries cleanly and executes exactly once.
    agent.handle_input(input(2), 0).unwrap();
    agent.handle_input(input(3), 0).unwrap();
    assert_eq!(agent.input_backend().events.len(), 3);
}

#[test]
fn agent_wire_codes_are_catalogued_protocol_codes() {
    // B-01: every AgentError protocol_code is a registered wire
    // code; internal reason() names (FILE_POLICY etc.) never are.
    use qfcore_agent::error::FileFailure;
    use qfcore_agent::AgentError;
    let catalog = qfcore_protocol::product::error_code_catalog();
    let errors = [
        AgentError::Capture("x".into()),
        AgentError::Encode("x".into()),
        AgentError::Input("x".into()),
        AgentError::InputUnconfirmed("x".into()),
        AgentError::InputSequence("x".into()),
        AgentError::InputClosed("x".into()),
        AgentError::File(FileFailure::Policy("x".into())),
        AgentError::File(FileFailure::Integrity("x".into())),
        AgentError::File(FileFailure::Resource("x".into())),
        AgentError::File(FileFailure::Io("x".into())),
        AgentError::File(FileFailure::Protocol("x".into())),
        AgentError::File(FileFailure::Incomplete("x".into())),
        AgentError::RecoveryDenied(qfcore_agent::authz::AuthzDeny::Revoked),
        AgentError::Encode("ENCODER_UNAVAILABLE: x".into()),
        AgentError::Clipboard("x".into()),
        AgentError::Audio("x".into()),
        AgentError::Privacy("x".into()),
        AgentError::Transport("x".into()),
        AgentError::State("x".into()),
        AgentError::Cleanup("x".into()),
        AgentError::PlatformUnsupported("x".into()),
    ];
    for err in &errors {
        assert!(
            catalog.contains(&err.protocol_code()),
            "{} -> {} not in catalog",
            err.reason(),
            err.protocol_code()
        );
        assert!(
            qfcore_protocol::contract::wire_error_retryable(err.protocol_code()).is_some(),
            "{} missing retryability verdict",
            err.protocol_code()
        );
    }
}

#[test]
fn unknown_injection_effect_cannot_enter_backend_again() {
    let root = temp_root("unknown-effect");
    let mut agent = make_agent(&root);
    agent.register().unwrap();
    accept_authorized(&mut agent, 1, false);
    let input = SequencedInput {
        generation: 1,
        input_seq: 1,
        display: None,
        event: InputEvent::Key {
            key: KeyCode::SHIFT,
            down: true,
        },
    };
    agent.input_backend_mut().fail_after_effect = true;
    let first = agent
        .handle_input(input.clone(), 0)
        .expect_err("lost host confirmation must fail the batch");
    assert_eq!(
        first.protocol_code(),
        "INPUT_UNCONFIRMED",
        "an effect may already have landed; it must not be reported as a retryable dispatch failure"
    );
    let second = agent
        .handle_input(input, 0)
        .expect_err("the fenced generation must not accept the same batch again");
    assert_eq!(second.protocol_code(), "SESSION_EXPIRED");
    let backend = agent.input_backend();
    assert_eq!(backend.events.len(), 1);
    assert!(backend.pressed_keys.is_empty());
    assert!(!agent.gate().unwrap().is_accepting());
}

#[test]
fn pacing_keeps_the_target_on_five_ms_ticks_without_bursting_after_a_pause() {
    for fps in [60, 24, 30, 50, 90, 120] {
        let mut limiter = FrameRateLimiter::new(fps).unwrap();
        let mut count = 0;
        for now in (0..60_000).step_by(5) {
            if limiter.try_acquire(now) {
                count += 1;
                assert!(!limiter.try_acquire(now));
            }
        }
        println!("target_fps={fps} tick_ms=5 simulated_ms=60000 frames={count}");
        assert_eq!(count, 60 * fps);
        assert!(limiter.try_acquire(100_000));
        assert!(!limiter.try_acquire(100_001));
        limiter.reset();
        assert!(limiter.try_acquire(u64::MAX));
        assert!(!limiter.try_acquire(u64::MAX));
    }
}

#[test]
fn sixty_fps_is_the_default_but_explicit_rates_still_win() {
    let config = AgentConfig::new("127.0.0.1:8080".parse().unwrap(), "test");
    assert_eq!(config.fps, 60);
    let mut limiter = FrameRateLimiter::new(config.fps).unwrap();
    assert!(limiter.try_acquire(0));
    limiter.set_fps(15).unwrap();
    assert!(limiter.try_acquire(1));
    assert!(!limiter.try_acquire(34));
    assert!(limiter.try_acquire(68));
}
