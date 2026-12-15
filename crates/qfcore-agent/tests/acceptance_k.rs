//! Local acceptance that can actually run on this host: a multi-megabyte
//! file through the real file service, the full virtual-key matrix
//! through the mock injector, and every authorization deny path.
//! None of this is a physical keyboard, a second machine, or Windows
//! `SendInput`.

use std::path::PathBuf;

use qfcore_agent::authz::{authorize, AuthzDeny, ProtectedOp, SessionAuthorization};
use qfcore_agent::files::{AllowlistPathPolicy, FileRequest, FileResponse, FileService};
use qfcore_agent::input::{
    is_extended_vk, key_matrix, InputBackend, InputEvent, KeyCode, MockInputBackend,
};
use qfcore_agent::AgentState;
use qfcore_protocol::authorization::Capability;
use qfcore_protocol::file_transfer::{sha256_of, Manifest, CHUNK_SIZE};

fn temp_root(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "qfcore-accept-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn context() -> qfcore_agent::files::TransferContext {
    qfcore_agent::files::TransferContext {
        account_id: "acct-1".into(),
        device_id: "dev-1".into(),
        session_id: [9u8; 16],
        generation: 1,
        can_read: true,
        can_write: true,
    }
}

#[test]
fn large_file_round_trip_and_resume_keeps_bytes() {
    let root = temp_root("file");
    let read = root.join("share");
    let write = root.join("inbox");
    std::fs::create_dir_all(&read).unwrap();
    std::fs::create_dir_all(&write).unwrap();
    // 2 MiB + 100 bytes: 65 chunks, last one short. Bigger than the
    // existing 70 KiB resume test, still inside the transfer budget.
    let len = 2 * 1024 * 1024 + 100;
    let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    std::fs::write(read.join("blob.bin"), &payload).unwrap();

    let mut service = FileService::new(
        AllowlistPathPolicy::new(&[read.clone(), write.clone()], std::slice::from_ref(&write))
            .unwrap(),
    );
    service.set_session_context(context());

    let manifest = match service
        .handle(FileRequest::Download {
            path: "blob.bin".into(),
        })
        .unwrap()
    {
        FileResponse::DownloadManifest(manifest) => manifest,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(manifest.file_len, len as u64);
    assert_eq!(manifest.chunk_count(), 65);
    let mut got = vec![0u8; len];
    let mut pending: Vec<u32> = (0..manifest.chunk_count()).collect();
    // Fetch even chunks first, then the rest: a resume of the download
    // from the controller's missing set, same transfer id.
    let evens: Vec<u32> = pending.iter().copied().filter(|i| i % 2 == 0).collect();
    for index in evens {
        let chunk = service.download_chunk(manifest.transfer_id, index).unwrap();
        let start = index as usize * CHUNK_SIZE;
        got[start..start + chunk.len()].copy_from_slice(&chunk);
        pending.retain(|i| *i != index);
    }
    for index in pending {
        let chunk = service.download_chunk(manifest.transfer_id, index).unwrap();
        let start = index as usize * CHUNK_SIZE;
        got[start..start + chunk.len()].copy_from_slice(&chunk);
    }
    assert_eq!(sha256_of(&got), sha256_of(&payload));

    let upload = Manifest::build([4u8; 16], "back.bin", &payload).unwrap();
    let missing = match service
        .handle(FileRequest::UploadBegin {
            manifest: upload.clone(),
            dest_dir: ".".into(),
        })
        .unwrap()
    {
        FileResponse::UploadMissing(missing) => missing,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(missing.len() as u32, upload.chunk_count());
    let chunk_bytes = |index: u32| {
        let start = index as usize * CHUNK_SIZE;
        let end = (start + CHUNK_SIZE).min(payload.len());
        payload[start..end].to_vec()
    };
    for index in missing.iter().filter(|index| *index % 3 != 0) {
        service
            .handle(FileRequest::UploadChunk {
                transfer_id: upload.transfer_id,
                index: *index,
                data: chunk_bytes(*index),
            })
            .unwrap();
    }
    let missing = match service
        .handle(FileRequest::UploadBegin {
            manifest: upload.clone(),
            dest_dir: ".".into(),
        })
        .unwrap()
    {
        FileResponse::UploadMissing(missing) => missing,
        other => panic!("unexpected {other:?}"),
    };
    assert!(missing.iter().all(|index| index % 3 == 0));
    assert!(!missing.is_empty());
    for index in missing {
        service
            .handle(FileRequest::UploadChunk {
                transfer_id: upload.transfer_id,
                index,
                data: chunk_bytes(index),
            })
            .unwrap();
    }
    match service
        .handle(FileRequest::UploadFinish {
            transfer_id: upload.transfer_id,
        })
        .unwrap()
    {
        FileResponse::UploadFinished { file_sha256 } => {
            assert_eq!(file_sha256, sha256_of(&payload));
        }
        other => panic!("unexpected {other:?}"),
    }
    let written = std::fs::read(write.join("back.bin")).unwrap();
    assert_eq!(written, payload);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn key_matrix_press_release_matches_extended_flag() {
    let keys = key_matrix();
    assert_eq!(keys.len(), 120);
    let mut seen = std::collections::BTreeSet::new();
    assert!(keys.iter().all(|key| seen.insert(key.0)));
    for vk in 0u16..=0xff {
        if is_extended_vk(KeyCode(vk)) {
            assert!(
                seen.contains(&vk),
                "extended vk {vk:#x} missing from matrix"
            );
        }
    }
    let mut backend = MockInputBackend::default();
    for key in &keys {
        backend
            .inject(&InputEvent::Key {
                key: *key,
                down: true,
            })
            .unwrap();
        assert!(backend.pressed_keys.contains(key));
        backend
            .inject(&InputEvent::Key {
                key: *key,
                down: false,
            })
            .unwrap();
        assert!(!backend.pressed_keys.contains(key));
    }
    assert!(backend.pressed_keys.is_empty());
    let modifiers = [
        KeyCode::SHIFT,
        KeyCode::CONTROL,
        KeyCode::ALT,
        KeyCode(0xa0),
        KeyCode(0xa1),
        KeyCode(0xa2),
        KeyCode(0xa3),
        KeyCode(0xa4),
        KeyCode(0xa5),
    ];
    backend
        .inject(&InputEvent::Combo {
            keys: modifiers.to_vec(),
        })
        .unwrap();
    assert!(
        backend.pressed_keys.is_empty(),
        "a chord releases in reverse"
    );
}

fn live(granted: &[Capability], deadline: u64, revoked: bool) -> SessionAuthorization {
    let mut auth = SessionAuthorization::pending([3u8; 16], 1, deadline, false);
    auth.activate(granted.to_vec());
    auth.revoked = revoked;
    auth
}

#[test]
fn authorization_deny_paths_cover_every_operation() {
    let ops = [
        ProtectedOp::ViewDesktop,
        ProtectedOp::Keyboard,
        ProtectedOp::Pointer,
        ProtectedOp::FileRead,
        ProtectedOp::FileWrite,
        ProtectedOp::ClipboardRead,
        ProtectedOp::ClipboardWrite,
        ProtectedOp::AudioListen,
    ];
    let caps = [
        Capability::ViewDesktop,
        Capability::InputKeyboard,
        Capability::InputPointer,
        Capability::FileRead,
        Capability::FileWrite,
        Capability::ClipboardRead,
        Capability::ClipboardWrite,
        Capability::AudioListen,
    ];
    let all = live(&caps, 1_000, false);
    for (op, cap) in ops.iter().zip(caps) {
        assert_eq!(
            authorize(AgentState::InSession, Some(&all), *op, Some(1), 0),
            Ok(())
        );
        let mut only = Vec::new();
        for other in caps {
            if other != cap {
                only.push(other);
            }
        }
        let missing = live(&only, 1_000, false);
        assert_eq!(
            authorize(AgentState::InSession, Some(&missing), *op, Some(1), 0),
            Err(AuthzDeny::CapabilityMissing)
        );
    }
    let auth = live(&caps, 1_000, false);
    assert_eq!(
        authorize(
            AgentState::InSession,
            None,
            ProtectedOp::ViewDesktop,
            Some(1),
            0
        ),
        Err(AuthzDeny::NoSession)
    );
    let mut pending = SessionAuthorization::pending([3u8; 16], 1, 1_000, false);
    assert_eq!(
        authorize(
            AgentState::InSession,
            Some(&pending),
            ProtectedOp::ViewDesktop,
            Some(1),
            0
        ),
        Err(AuthzDeny::NotAuthorized)
    );
    pending.revoked = true;
    assert_eq!(
        authorize(
            AgentState::InSession,
            Some(&pending),
            ProtectedOp::Keyboard,
            Some(1),
            0
        ),
        Err(AuthzDeny::Revoked)
    );
    let revoked = live(&caps, 5_000, true);
    assert_eq!(
        authorize(
            AgentState::InSession,
            Some(&revoked),
            ProtectedOp::FileRead,
            Some(1),
            0
        ),
        Err(AuthzDeny::Revoked)
    );
    assert_eq!(
        authorize(
            AgentState::InSession,
            Some(&auth),
            ProtectedOp::FileWrite,
            Some(1),
            1_000
        ),
        Err(AuthzDeny::LeaseExpired)
    );
    assert_eq!(
        authorize(
            AgentState::InSession,
            Some(&auth),
            ProtectedOp::AudioListen,
            Some(2),
            0
        ),
        Err(AuthzDeny::StaleGeneration)
    );
    assert_eq!(
        authorize(
            AgentState::InSession,
            Some(&auth),
            ProtectedOp::Pointer,
            None,
            0
        ),
        Err(AuthzDeny::StaleGeneration)
    );
    assert_eq!(
        authorize(
            AgentState::Registered,
            Some(&auth),
            ProtectedOp::ViewDesktop,
            Some(1),
            0
        ),
        Err(AuthzDeny::WrongState)
    );

    let recovering = live(&caps, 1_000, false);
    assert_eq!(
        authorize(
            AgentState::TransportLost,
            Some(&recovering),
            ProtectedOp::Recover,
            Some(2),
            0
        ),
        Ok(())
    );
    assert_eq!(
        authorize(
            AgentState::TransportLost,
            Some(&recovering),
            ProtectedOp::Recover,
            Some(2),
            1_000
        ),
        Err(AuthzDeny::LeaseExpired)
    );
    let revoked_recovery = live(&caps, 5_000, true);
    assert_eq!(
        authorize(
            AgentState::TransportLost,
            Some(&revoked_recovery),
            ProtectedOp::Recover,
            Some(2),
            0
        ),
        Err(AuthzDeny::Revoked)
    );
    assert!(revoked_recovery.revoked);
    assert_eq!(
        AuthzDeny::LeaseExpired.recovery_protocol_code(),
        "LEASE_EXPIRED"
    );
    assert_eq!(
        AuthzDeny::Revoked.recovery_protocol_code(),
        "RECOVERY_DENIED"
    );
    assert_eq!(AuthzDeny::LeaseExpired.protocol_code(), "LEASE_EXPIRED");
    assert_eq!(AuthzDeny::Revoked.protocol_code(), "DEVICE_REVOKED");
}
