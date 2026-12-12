//! Mock server/agent over real QUIC loopback (UDP 127.0.0.1).
//! The mock verifies the server credential and runs the real
//! protocol device handshake; desktop/input/file use QFCT v1.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qfcore_controller::display_compat::LogicalPoint;
use qfcore_controller::frame_codec::{encode_delta, encode_keyframe};
use qfcore_controller::wire::{channel, msg, Reader, Writer};
use qfcore_controller::{
    Controller, ControllerError, DeviceInfo, DownloadState, InputEvent, ServerAuth,
};
use qfcore_protocol::authorization::Capability;
use qfcore_protocol::credential::{
    test_only_issuer_signing_key, test_only_issuer_verifying_key, verify_issued_authorization,
    IssuedAuthorization, SingleUseRegistry,
};
use qfcore_protocol::file_transfer::{ConfirmedBitmap, Manifest};
use qfcore_protocol::handshake::{
    now_unix_ms, random_challenge, ControllerParams, DeviceParams, DeviceServer, HandshakeChannel,
    HandshakeConfig, HandshakeError,
};
use qfcore_protocol::resume::{decode_chunk_frame, encode_chunk_frame, ResumeReceiver};
use qfcore_protocol::signature::{
    test_device_kid, test_device_signing_key, test_device_verifying_key, AuthorizationPayloadV1,
};
use qfcore_transport::{QuicEndpoint, QuicRecvStream, QuicSendStream, TestTls};

#[derive(Default)]
struct State {
    inputs: Vec<String>,
    files: HashMap<String, Vec<u8>>,
    uploads: HashMap<[u8; 16], ResumeReceiver>,
    get_attempts: Vec<Vec<u32>>,
    put_attempts: Vec<Vec<u32>>,
    keyframe_requests: u32,
    drop_first_get: bool,
    drop_first_put: bool,
    corrupt_chunk: bool,
    get_count: usize,
    put_count: usize,
}
type Shared = Arc<Mutex<State>>;

fn pattern(seed: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| seed.wrapping_add((i % 241) as u8)).collect()
}
fn frame_a() -> Vec<u8> {
    pattern(5, 64 * 48 * 4)
}
fn frame_b() -> Vec<u8> {
    let mut b = frame_a();
    b[500..900].fill(0x7E);
    b
}

struct QuicChannel {
    send: QuicSendStream,
    recv: QuicRecvStream,
    handle: tokio::runtime::Handle,
}
impl std::fmt::Debug for QuicChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicChannel").finish_non_exhaustive()
    }
}
impl HandshakeChannel for QuicChannel {
    fn write_wire_frame(&mut self, wire: &[u8]) -> Result<(), HandshakeError> {
        if wire.len() <= 4 {
            return Err(HandshakeError::new("MALFORMED_FRAME", "empty"));
        }
        let payload = wire[4..].to_vec();
        self.handle
            .block_on(self.send.send_frame(&payload))
            .map_err(|e| HandshakeError::new("TRANSPORT_LOST", format!("{e:?}")))
    }
    fn read_wire_frame(&mut self, deadline: Instant) -> Result<Vec<u8>, HandshakeError> {
        let timeout = deadline.saturating_duration_since(Instant::now());
        match self
            .handle
            .block_on(tokio::time::timeout(timeout, self.recv.recv_frame()))
        {
            Ok(Ok(b)) => Ok(b),
            Ok(Err(e)) => Err(HandshakeError::new("TRANSPORT_LOST", format!("{e:?}"))),
            Err(_) => Err(HandshakeError::new("FRAME_TIMEOUT", "timeout")),
        }
    }
}

async fn send(send: &mut QuicSendStream, bytes: &[u8]) {
    let _ = send.send_frame(bytes).await;
}
fn err_bytes(code: &str, detail: &str, retryable: bool) -> Vec<u8> {
    qfcore_controller::wire::error_message(code, detail, retryable)
}

async fn handle_control(mut send_s: QuicSendStream, mut recv: QuicRecvStream) {
    let mut registry = SingleUseRegistry::new();
    while let Ok(bytes) = recv.recv_frame().await {
        let Ok((kind, mut r)) = Reader::new(&bytes) else {
            return;
        };
        match kind {
            msg::AUTH_REQ => {
                let account = r.str().unwrap_or_default();
                let cred = qfcore_controller::wire::read_credential(&mut r);
                let ok = match cred {
                    Ok(c) => {
                        c.payload().account_id == account
                            && verify_issued_authorization(
                                &c,
                                &test_only_issuer_verifying_key(),
                                now_unix_ms(),
                                &mut registry,
                            )
                            .is_ok()
                    }
                    Err(_) => false,
                };
                if ok {
                    let mut w = Writer::new(msg::AUTH_OK);
                    w.str(&account);
                    send(&mut send_s, &w.0).await;
                } else {
                    send(
                        &mut send_s,
                        &err_bytes("POLICY_DENIED", "bad credential", false),
                    )
                    .await;
                }
            }
            msg::LIST_REQ => {
                let devices = [
                    DeviceInfo {
                        id: "dev-1".into(),
                        name: "Desk".into(),
                        platform: "windows".into(),
                        online: true,
                    },
                    DeviceInfo {
                        id: "dev-off".into(),
                        name: "Old".into(),
                        platform: "linux".into(),
                        online: false,
                    },
                ];
                let mut w = Writer::new(msg::LIST_RESP);
                w.u32(devices.len() as u32);
                for d in &devices {
                    qfcore_controller::wire::write_device(&mut w, d);
                }
                send(&mut send_s, &w.0).await;
            }
            msg::OPEN_REQ => {
                let device = r.str().unwrap_or_default();
                if device == "dev-off" {
                    send(
                        &mut send_s,
                        &err_bytes("TRANSPORT_LOST", "device offline", true),
                    )
                    .await;
                } else if device != "dev-1" {
                    send(
                        &mut send_s,
                        &err_bytes("POLICY_DENIED", "unknown device", false),
                    )
                    .await;
                } else {
                    let displays = [
                        qfcore_controller::display_compat::DisplayInfo {
                            id: qfcore_controller::display_compat::DisplayId(1),
                            origin_x: 0,
                            origin_y: 0,
                            width_px: 64,
                            height_px: 48,
                            scale: qfcore_controller::display_compat::Scale::unity(),
                        },
                        qfcore_controller::display_compat::DisplayInfo {
                            id: qfcore_controller::display_compat::DisplayId(2),
                            origin_x: 64,
                            origin_y: 0,
                            width_px: 32,
                            height_px: 48,
                            scale: qfcore_controller::display_compat::Scale::new(3, 2).unwrap(),
                        },
                    ];
                    let mut w = Writer::new(msg::OPEN_OK);
                    w.str(&device);
                    w.u32(displays.len() as u32);
                    for d in &displays {
                        qfcore_controller::wire::write_display(&mut w, d);
                    }
                    send(&mut send_s, &w.0).await;
                }
            }
            _ => return,
        }
    }
}

async fn handle_desktop(mut send_s: QuicSendStream, mut recv: QuicRecvStream, state: Shared) {
    let a = frame_a();
    let b = frame_b();
    for f in [
        encode_keyframe(0, 64, 48, &a).unwrap(),
        encode_delta(2, 1, 64, 48, &a, &b).unwrap(),
    ] {
        let mut w = Writer::new(msg::DESKTOP_FRAME);
        w.u64(f.seq);
        w.u32(f.width);
        w.u32(f.height);
        w.bool(f.keyframe);
        w.u64(f.base_seq.unwrap_or(u64::MAX));
        w.u8(f.codec);
        w.bytes(&f.payload);
        send(&mut send_s, &w.0).await;
    }
    // Wait for keyframe request, then resync with keyframe seq 3.
    if let Ok(bytes) = recv.recv_frame().await {
        if let Ok((kind, _)) = Reader::new(&bytes) {
            if kind == msg::KEYFRAME_REQ {
                state.lock().unwrap().keyframe_requests += 1;
                let f = encode_keyframe(3, 64, 48, &b).unwrap();
                let mut w = Writer::new(msg::DESKTOP_FRAME);
                w.u64(f.seq);
                w.u32(f.width);
                w.u32(f.height);
                w.bool(true);
                w.u64(u64::MAX);
                w.u8(f.codec);
                w.bytes(&f.payload);
                send(&mut send_s, &w.0).await;
            }
        }
    }
    while recv.recv_frame().await.is_ok() {}
}

async fn handle_input(mut _send: QuicSendStream, mut recv: QuicRecvStream, state: Shared) {
    while let Ok(bytes) = recv.recv_frame().await {
        let Ok((kind, mut r)) = Reader::new(&bytes) else {
            return;
        };
        let desc = match kind {
            msg::INPUT_EVENT => {
                let seq = r.u64().unwrap_or(0);
                let k = r.u8().unwrap_or(0);
                match k {
                    1 => format!(
                        "move seq={seq} d={} x={} y={}",
                        r.u32().unwrap_or(0),
                        r.i32().unwrap_or(0),
                        r.i32().unwrap_or(0)
                    ),
                    2 => format!(
                        "button seq={seq} d={} x={} y={} b={} down={}",
                        r.u32().unwrap_or(0),
                        r.i32().unwrap_or(0),
                        r.i32().unwrap_or(0),
                        r.u8().unwrap_or(0),
                        r.bool().unwrap_or(false)
                    ),
                    4 => format!(
                        "key seq={seq} code={} down={}",
                        r.u32().unwrap_or(0),
                        r.bool().unwrap_or(false)
                    ),
                    _ => format!("input seq={seq} kind={k}"),
                }
            }
            msg::RELEASE_ALL => {
                let seq = r.u64().unwrap_or(0);
                let nk = r.u32().unwrap_or(0);
                let mut keys = Vec::new();
                for _ in 0..nk {
                    keys.push(r.u32().unwrap_or(0));
                }
                format!("release_all seq={seq} keys={keys:?}")
            }
            _ => return,
        };
        state.lock().unwrap().inputs.push(desc);
    }
}

async fn handle_file(
    mut send_s: QuicSendStream,
    mut recv: QuicRecvStream,
    state: Shared,
    generation: u64,
) {
    while let Ok(bytes) = recv.recv_frame().await {
        let Ok((kind, mut r)) = Reader::new(&bytes) else {
            return;
        };
        match kind {
            msg::FILE_LIST_REQ => {
                let _path = r.str().unwrap_or_default();
                let entries: Vec<(String, bool, u64)> = {
                    let st = state.lock().unwrap();
                    let mut v = vec![("docs".to_string(), true, 0)];
                    for (name, data) in &st.files {
                        v.push((name.clone(), false, data.len() as u64));
                    }
                    v.sort();
                    v
                };
                let mut w = Writer::new(msg::FILE_LIST_RESP);
                w.u32(entries.len() as u32);
                for (name, is_dir, size) in &entries {
                    qfcore_controller::wire::write_entry(
                        &mut w,
                        &qfcore_controller::RemoteEntry {
                            name: name.clone(),
                            is_dir: *is_dir,
                            size: *size,
                        },
                    );
                }
                send(&mut send_s, &w.0).await;
            }
            msg::FILE_GET_REQ => {
                let path = r.str().unwrap_or_default();
                let _manifest = r.opt_bytes().unwrap_or(None);
                let bitmap = r.opt_bytes().unwrap_or(None);
                let data = state.lock().unwrap().files.get(&path).cloned();
                let Some(data) = data else {
                    send(
                        &mut send_s,
                        &err_bytes("POLICY_DENIED", "no such file", false),
                    )
                    .await;
                    continue;
                };
                let name = path.rsplit('/').next().unwrap_or("file.bin");
                let manifest = Manifest::build([9u8; 16], name, &data).unwrap();
                let mut w = Writer::new(msg::FILE_MANIFEST);
                w.bytes(&manifest.encode());
                send(&mut send_s, &w.0).await;
                let confirmed: Vec<bool> = match bitmap {
                    Some(b) => {
                        let bm = ConfirmedBitmap::decode(&b).unwrap();
                        (0..manifest.chunk_count())
                            .map(|i| bm.is_confirmed(i))
                            .collect()
                    }
                    None => vec![false; manifest.chunk_count() as usize],
                };
                let (drop, corrupt) = {
                    let mut st = state.lock().unwrap();
                    st.get_count += 1;
                    (st.drop_first_get && st.get_count == 1, st.corrupt_chunk)
                };
                let mut sent = Vec::new();
                for (i, chunk) in manifest.chunks.iter().enumerate() {
                    if confirmed[i] {
                        continue;
                    }
                    let start = i * 32_768;
                    let mut payload = data[start..start + chunk.len as usize].to_vec();
                    if corrupt && sent.is_empty() {
                        payload[0] ^= 0xFF;
                    }
                    let mut w = Writer::new(msg::FILE_CHUNK);
                    w.bytes(&encode_chunk_frame(generation, chunk.index, &payload));
                    send(&mut send_s, &w.0).await;
                    sent.push(chunk.index);
                    if drop {
                        state.lock().unwrap().get_attempts.push(sent);
                        return; // stream drops mid-transfer
                    }
                }
                state.lock().unwrap().get_attempts.push(sent);
                send(&mut send_s, &Writer::new(msg::FILE_DONE).0).await;
            }
            msg::FILE_PUT_REQ => {
                let path = r.str().unwrap_or_default();
                let manifest = Manifest::decode(&r.bytes().unwrap_or_default()).unwrap();
                let transfer_id = manifest.transfer_id;
                let bitmap = {
                    let mut st = state.lock().unwrap();
                    let recv = st.uploads.entry(transfer_id).or_insert_with(|| {
                        let mut rr = ResumeReceiver::new(generation);
                        rr.accept_manifest(manifest.clone(), generation).unwrap();
                        rr
                    });
                    let mut bm = ConfirmedBitmap::new(manifest.chunk_count());
                    for (i, b) in recv.confirmed_bitmap().iter().enumerate() {
                        if *b {
                            bm.set(i as u32);
                        }
                    }
                    bm
                };
                let mut w = Writer::new(msg::FILE_BITMAP);
                w.bytes(&bitmap.encode());
                send(&mut send_s, &w.0).await;
                let drop = {
                    let mut st = state.lock().unwrap();
                    st.put_count += 1;
                    st.drop_first_put && st.put_count == 1
                };
                let mut received = Vec::new();
                loop {
                    let Ok(bytes) = recv.recv_frame().await else {
                        return;
                    };
                    let Ok((k, mut rr)) = Reader::new(&bytes) else {
                        return;
                    };
                    if k != msg::FILE_CHUNK {
                        return;
                    }
                    let frame = rr.bytes().unwrap_or_default();
                    let Some((gen, index, payload)) = decode_chunk_frame(&frame) else {
                        return;
                    };
                    let rejected = {
                        let mut st = state.lock().unwrap();
                        let up = st.uploads.get_mut(&transfer_id).unwrap();
                        up.accept_chunk(gen, index, &payload).is_err()
                    };
                    if rejected {
                        send(
                            &mut send_s,
                            &err_bytes("MALFORMED_FRAME", "chunk rejected", false),
                        )
                        .await;
                        return;
                    }
                    received.push(index);
                    let mut w = Writer::new(msg::FILE_ACK);
                    w.u32(index);
                    send(&mut send_s, &w.0).await;
                    if drop {
                        state.lock().unwrap().put_attempts.push(received);
                        return; // drop after first ack
                    }
                    let complete = state.lock().unwrap().uploads[&transfer_id]
                        .missing_indices()
                        .is_empty();
                    if complete {
                        break;
                    }
                }
                state.lock().unwrap().put_attempts.push(received);
                let assembled = {
                    let st = state.lock().unwrap();
                    let up = &st.uploads[&transfer_id];
                    assert!(up.verify_file_hash().is_ok());
                    up.assemble().unwrap()
                };
                state.lock().unwrap().files.insert(path, assembled);
                send(&mut send_s, &Writer::new(msg::FILE_DONE).0).await;
            }
            _ => return,
        }
    }
}

fn start_server(state: Shared) -> (SocketAddr, TestTls) {
    let tls = TestTls::generate().unwrap();
    let endpoint = QuicEndpoint::server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &tls,
        None,
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(Ok(conn)) = endpoint.accept().await {
            let state = state.clone();
            tokio::spawn(async move {
                // First stream: control.
                let Ok((send, recv)) = conn.accept_bi().await else {
                    return;
                };
                tokio::spawn(handle_control(send, recv));
                while let Ok((send, mut recv)) = conn.accept_bi().await {
                    let state = state.clone();
                    tokio::spawn(async move {
                        let Ok(hello) = recv.recv_frame().await else {
                            return;
                        };
                        let Ok((kind, mut r)) = Reader::new(&hello) else {
                            return;
                        };
                        if kind != msg::CHANNEL_HELLO {
                            return;
                        }
                        let chan = r.u8().unwrap_or(255);
                        let _session = r.fixed::<16>().unwrap_or([0; 16]);
                        let generation = r.u64().unwrap_or(1);
                        match chan {
                            channel::HANDSHAKE => {
                                let handle = tokio::runtime::Handle::current();
                                let _ = tokio::task::spawn_blocking(move || {
                                    let server = DeviceServer::new(
                                        DeviceParams {
                                            device_id: "dev-1".into(),
                                            signing_key: test_device_signing_key(),
                                            issuer_verifying_key: test_only_issuer_verifying_key(),
                                        },
                                        HandshakeConfig::default(),
                                    );
                                    server.serve_connection(QuicChannel { send, recv, handle })
                                })
                                .await;
                            }
                            channel::DESKTOP => handle_desktop(send, recv, state).await,
                            channel::INPUT => handle_input(send, recv, state).await,
                            channel::FILE => handle_file(send, recv, state, generation).await,
                            _ => {}
                        }
                    });
                }
            });
        }
    });
    (addr, tls)
}

fn issue(account: &str, device: &str, session_id: [u8; 16]) -> IssuedAuthorization {
    let now = now_unix_ms();
    IssuedAuthorization::issue(
        AuthorizationPayloadV1 {
            issuer: "qf-coordinator-1".into(),
            kid: "key-2026-11-a".into(),
            account_id: account.into(),
            device_id: device.into(),
            session_id,
            generation: 1,
            capabilities: vec![
                Capability::ViewDesktop,
                Capability::InputKeyboard,
                Capability::InputPointer,
                Capability::FileRead,
                Capability::FileWrite,
            ],
            issued_at_ms: now,
            not_before_ms: now,
            expires_at_ms: now + 120_000,
            credential_id: random_challenge(),
            has_unknown_security_field: false,
        },
        &test_only_issuer_signing_key(),
    )
    .unwrap()
}

async fn connect(addr: SocketAddr, tls: &TestTls) -> Controller {
    Controller::connect(
        addr,
        tls,
        ServerAuth {
            account_id: "acct-1".into(),
            credential: issue("acct-1", "qfcore-server", random_challenge()),
        },
    )
    .await
    .unwrap()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}
async fn udp_ok() -> bool {
    tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .map(|s| {
            s.try_send_to(b"probe", "127.0.0.1:9".parse().unwrap())
                .is_ok()
        })
        .unwrap_or(false)
}
macro_rules! require_udp {
    ($rt:expr) => {
        if !$rt.block_on(udp_ok()) {
            eprintln!("SKIPPED: UDP blocked");
            return;
        }
    };
}

#[test]
fn full_session_list_frames_input_files_resume() {
    let rt = runtime();
    require_udp!(rt);
    rt.block_on(async {
        let state: Shared = Arc::new(Mutex::new(State {
            drop_first_get: true,
            drop_first_put: true,
            ..Default::default()
        }));
        state
            .lock()
            .unwrap()
            .files
            .insert("docs/a.bin".into(), pattern(11, 70_000));
        let (addr, tls) = start_server(state.clone());
        let mut controller = connect(addr, &tls).await;

        let devices = controller.list_devices().await.unwrap();
        assert_eq!(devices.len(), 2);
        assert!(devices[0].online && !devices[1].online);

        // Offline device refusal carries the error code.
        let session_id = random_challenge();
        let params = |device: &str, sid: [u8; 16]| ControllerParams {
            account_id: "acct-1".into(),
            device_id: device.into(),
            session_id: sid,
            generation: 1,
            requested_capabilities: vec![
                Capability::ViewDesktop,
                Capability::InputPointer,
                Capability::InputKeyboard,
                Capability::FileRead,
                Capability::FileWrite,
            ],
            challenge: random_challenge(),
            device_verifying_key: test_device_verifying_key(),
            device_kid: test_device_kid(),
            issued: issue("acct-1", device, sid),
            attempt_zero_rtt: false,
            early_data: Vec::new(),
            tls_cert_kid: None,
        };
        let err = controller
            .open_session("dev-off", params("dev-off", random_challenge()))
            .await
            .err()
            .unwrap();
        assert_eq!(err.code(), "TRANSPORT_LOST");

        let mut session = controller
            .open_session("dev-1", params("dev-1", session_id))
            .await
            .unwrap();

        // Desktop: keyframe, gap, keyframe request, resync.
        let mut seen = Vec::new();
        let f0 = session
            .desktop
            .next_frame(&mut |f: &qfcore_controller::frame_codec::DecodedFrame| {
                seen.push(f.seq);
            })
            .await
            .unwrap();
        assert_eq!(f0.bgra, frame_a());
        let err = session
            .desktop
            .next_frame(&mut |_: &_| {})
            .await
            .err()
            .unwrap();
        assert!(matches!(
            err,
            ControllerError::FrameGap {
                expected: 1,
                got: 2
            }
        ));
        session.desktop.request_keyframe().await.unwrap();
        let f3 = session.desktop.next_frame(&mut |_: &_| {}).await.unwrap();
        assert_eq!(f3.bgra, frame_b());
        assert_eq!(seen, vec![0]);

        // Input: DPI mapping display2 logical(10,10) -> physical(79,15).
        session
            .input
            .send_event(&InputEvent::PointerMove {
                display: qfcore_controller::display_compat::DisplayId(2),
                logical: LogicalPoint { x: 10, y: 10 },
            })
            .await
            .unwrap();
        session
            .input
            .send_event(&InputEvent::Key {
                code: 65,
                down: true,
            })
            .await
            .unwrap();
        session.input.release_all().await.unwrap();
        assert!(session.input.pressed_keys().is_empty());

        // Files: list, download with drop+resume, upload with drop+resume.
        let entries = session.file.list("docs").await.unwrap();
        assert!(entries
            .iter()
            .any(|e| e.name == "docs/a.bin" && e.size == 70_000));
        let mut dl = DownloadState::new();
        let mut progress = Vec::new();
        let first = session
            .file
            .download("docs/a.bin", &mut dl, &mut |p| {
                progress.push(p.confirmed_chunks)
            })
            .await;
        assert!(first.is_err(), "first download must drop");
        assert_eq!(dl.confirmed_count(), 1);
        session.file.reconnect().await.unwrap();
        let data = session
            .file
            .download("docs/a.bin", &mut dl, &mut |p| {
                progress.push(p.confirmed_chunks)
            })
            .await
            .unwrap();
        assert_eq!(data, pattern(11, 70_000));

        let upload_data = pattern(23, 70_000);
        let first = session
            .file
            .upload_with_id(
                "docs/up.bin",
                "up.bin",
                upload_data.clone(),
                [4u8; 16],
                &mut |_| {},
            )
            .await;
        assert!(first.is_err(), "first upload must drop");
        session.file.reconnect().await.unwrap();
        session
            .file
            .upload_with_id(
                "docs/up.bin",
                "up.bin",
                upload_data.clone(),
                [4u8; 16],
                &mut |_| {},
            )
            .await
            .unwrap();

        session.close().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let st = state.lock().unwrap();
        assert_eq!(st.keyframe_requests, 1);
        assert!(
            st.inputs
                .iter()
                .any(|s| s.contains("move") && s.contains("x=79") && s.contains("y=15")),
            "inputs: {:?}",
            st.inputs
        );
        assert!(
            st.inputs
                .iter()
                .any(|s| s.contains("release_all") && s.contains("65")),
            "inputs: {:?}",
            st.inputs
        );
        assert_eq!(st.get_attempts, vec![vec![0], vec![1, 2]]);
        assert_eq!(st.put_attempts, vec![vec![0], vec![1, 2]]);
        assert_eq!(st.files["docs/up.bin"], upload_data);
    });
}

#[test]
fn corrupt_chunk_is_hash_mismatch() {
    let rt = runtime();
    require_udp!(rt);
    rt.block_on(async {
        let state: Shared = Arc::new(Mutex::new(State {
            corrupt_chunk: true,
            ..Default::default()
        }));
        state
            .lock()
            .unwrap()
            .files
            .insert("x.bin".into(), pattern(3, 40_000));
        let (addr, tls) = start_server(state);
        let mut controller = connect(addr, &tls).await;
        let sid = random_challenge();
        let mut session = controller
            .open_session(
                "dev-1",
                ControllerParams {
                    account_id: "acct-1".into(),
                    device_id: "dev-1".into(),
                    session_id: sid,
                    generation: 1,
                    requested_capabilities: vec![Capability::ViewDesktop, Capability::FileRead],
                    challenge: random_challenge(),
                    device_verifying_key: test_device_verifying_key(),
                    device_kid: test_device_kid(),
                    issued: issue("acct-1", "dev-1", sid),
                    attempt_zero_rtt: false,
                    early_data: Vec::new(),
                    tls_cert_kid: None,
                },
            )
            .await
            .unwrap();
        let mut dl = DownloadState::new();
        let err = session
            .file
            .download("x.bin", &mut dl, &mut |_| {})
            .await
            .err()
            .unwrap();
        assert!(matches!(err, ControllerError::HashMismatch(_)), "{err}");
        session.disconnect();
    });
}

#[test]
fn bad_server_credential_refused() {
    let rt = runtime();
    require_udp!(rt);
    rt.block_on(async {
        let state: Shared = Arc::new(Mutex::new(State::default()));
        let (addr, tls) = start_server(state);
        let err = Controller::connect(
            addr,
            &tls,
            ServerAuth {
                account_id: "acct-1".into(),
                credential: issue("acct-2", "qfcore-server", random_challenge()),
            },
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.code(), "POLICY_DENIED");
    });
}
