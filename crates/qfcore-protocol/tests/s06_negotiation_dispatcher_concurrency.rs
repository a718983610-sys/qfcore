//! Stage B concurrency tests: the real `Session` behind one lock.
//!
//! The session lock is the caller's `&mut Session` borrow; the tests
//! model it with a `Mutex<Session>` shared by two threads, started
//! together by a `Barrier`. Every assertion is an order-independent
//! aggregate (exactly one Accept / one Replay, counts, final state),
//! i.e. the linearisation property: each interleaving equals one of
//! the sequential histories. No thread ever touches a real peer, a
//! real file, or the network.
//!
//! Helpers are minimal copies of the ones in
//! `s06_negotiation_dispatcher.rs` (integration test files cannot
//! share code); each is marked with its source.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use qfcore_protocol::file_adapter::{FileReceiveOutcome, FileTransferAdapter};
use qfcore_protocol::file_transfer::{chunk_data, Manifest};
use qfcore_protocol::negotiation::{
    compute_transcript_hash, FileControlRoute, NegotiationDispatchOutcome, NegotiationError,
    NegotiationRole, NegotiationState, NegotiationSubtype, ACK_BODY_LEN, COMMON_HEADER_LEN,
    MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE, PROTOCOL_ID, SELECTED_VERSION_V2, SUBTYPE_ACK,
    SUBTYPE_PROPOSAL,
};
use qfcore_protocol::{
    Action, AuthorizationSnapshot, Capability, Session, SessionEvent, SessionState,
};

/// Exchange id used by every scenario unless a test says otherwise
/// (copied from `s06_negotiation_dispatcher.rs`).
const R: u128 = 0xA11CE;
/// Second exchange id (`R2 != R`).
const R2: u128 = 0xA11CF;

/// Fresh frame nonce per call (copied from
/// `s06_negotiation_dispatcher.rs`).
static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn nonce() -> u128 {
    NONCE_COUNTER.fetch_add(1, Ordering::Relaxed) as u128
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u128(out: &mut Vec<u8>, v: u128) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn common_header(subtype: u8, request_id: u128, session_id: [u8; 16], generation: u64) -> Vec<u8> {
    let mut body = Vec::with_capacity(COMMON_HEADER_LEN);
    put_u16(&mut body, PROTOCOL_ID);
    body.push(subtype);
    put_u128(&mut body, request_id);
    body.extend_from_slice(&session_id);
    put_u64(&mut body, generation);
    debug_assert_eq!(body.len(), COMMON_HEADER_LEN);
    body
}

/// Full-capability synthetic snapshot (copied from
/// `s06_negotiation_dispatcher.rs`).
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

fn input_ready_session() -> Session {
    let mut session = Session::new();
    let session_id = session.session_id();
    session.attach_authorization(full_authorization(session_id, 1));
    drive_to_input_ready(&mut session);
    // CS-X2 (§3.4 fixture migration): the trusted endpoint is
    // configured here, with the same values this file always passed
    // per-frame (Device, [1, 2]); record creation now reads the
    // configuration, so the behaviour is unchanged.
    session
        .configure_negotiation_endpoint(NegotiationRole::Device, &[1, 2])
        .unwrap();
    session
}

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

fn build_proposal_body(
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    versions: &[u16],
) -> Vec<u8> {
    let mut body = common_header(SUBTYPE_PROPOSAL, request_id, session_id, generation);
    body.push(versions.len() as u8);
    for v in versions {
        put_u16(&mut body, *v);
    }
    body
}

fn transcript(
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    proposal_versions: &[u16],
    responder_versions: &[u16],
    selected_version: u16,
) -> [u8; 32] {
    compute_transcript_hash(
        PROTOCOL_ID,
        request_id,
        session_id,
        generation,
        proposal_versions,
        responder_versions,
        selected_version,
    )
    .expect("transcript inputs are valid in the builder")
}

fn build_ack_body(
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    selected_version: u16,
    hash: [u8; 32],
) -> Vec<u8> {
    let mut body = common_header(SUBTYPE_ACK, request_id, session_id, generation);
    put_u16(&mut body, selected_version);
    body.extend_from_slice(&hash);
    debug_assert_eq!(body.len(), ACK_BODY_LEN);
    body
}

/// Drive a device session to OPEN (copied from
/// `s06_negotiation_dispatcher.rs`).
fn open_device_channel(session: &mut Session) -> u128 {
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Select]
        },
        "device Proposal must ACCEPT with SendSelect"
    );
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &ack,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::OpenConfirm]
        },
        "device Ack must ACCEPT with SendOpenConfirm"
    );
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Open),
        "device record must be Open after Ack"
    );
    R
}

/// A matched sender/receiver adapter pair for one transfer on
/// `session` (copied from `s06_negotiation_dispatcher.rs`).
fn router_pair(session: &Session) -> (FileTransferAdapter, FileTransferAdapter) {
    let transfer_id = [0xB1; 16];
    let data = b"stage-b-concurrency-fixture".to_vec();
    let (file_sha256, chunks) = chunk_data(&data);
    let manifest = Manifest::new(
        transfer_id,
        "stage-b.bin",
        data.len() as u64,
        file_sha256,
        chunks,
    )
    .unwrap();
    let sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data, session.generation()).unwrap();
    let receiver = FileTransferAdapter::new_receiver(transfer_id, session.generation());
    (sender, receiver)
}

fn manifest_wire(sender: &FileTransferAdapter, session: &Session) -> Vec<u8> {
    sender
        .manifest_frame(session, nonce().to_be_bytes())
        .expect("manifest frame must build on an InputReady session")
}

/// Dispatch one negotiation frame through the shared session lock.
fn dispatch(
    shared: &Arc<Mutex<Session>>,
    role: NegotiationRole,
    body: &[u8],
    generation: u64,
    session_id: [u8; 16],
    frame_nonce: u128,
) -> NegotiationDispatchOutcome {
    let mut session = shared.lock().expect("session lock must not be poisoned");
    session.receive_negotiation_frame(
        role,
        &[1, 2],
        body,
        generation,
        session_id,
        frame_nonce,
        false,
    )
}

#[test]
fn stage_b_a7_two_threads_one_nonce() {
    // A7: two threads dispatch the same frame (same nonce) at once.
    // Exactly one ACCEPTs, the other sees Replay; the nonce is
    // registered exactly once and U-06 is counted exactly once.
    let session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let frame_nonce = nonce();
    let shared = Arc::new(Mutex::new(session));
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            let proposal = proposal.clone();
            std::thread::spawn(move || {
                barrier.wait();
                dispatch(
                    &shared,
                    NegotiationRole::Device,
                    &proposal,
                    generation,
                    session_id,
                    frame_nonce,
                )
            })
        })
        .collect();
    let outcomes: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread must not panic"))
        .collect();
    let accepts = outcomes
        .iter()
        .filter(|o| matches!(o, NegotiationDispatchOutcome::Accept { .. }))
        .count();
    let replays = outcomes
        .iter()
        .filter(|o| **o == NegotiationDispatchOutcome::Replay)
        .count();
    assert_eq!(accepts, 1, "exactly one thread ACCEPTs: {outcomes:?}");
    assert_eq!(replays, 1, "exactly one thread sees Replay: {outcomes:?}");
    let session = shared.lock().expect("session lock must not be poisoned");
    assert_eq!(session.seen_nonce_count(), 1);
    assert_eq!(session.replay_detections(), 1);
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Selected)
    );
}

#[test]
fn stage_b_f1_2_two_stream_replay_counts_each() {
    // F1-2 (first half): two streams concurrently replay the same
    // registered nonce. Each counts once (2 < threshold 3), the
    // session stays InputReady, nothing is registered again.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let frame_nonce = nonce();
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    assert_eq!(session.seen_nonce_count(), 1);
    let shared = Arc::new(Mutex::new(session));
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            let proposal = proposal.clone();
            std::thread::spawn(move || {
                barrier.wait();
                dispatch(
                    &shared,
                    NegotiationRole::Device,
                    &proposal,
                    generation,
                    session_id,
                    frame_nonce,
                )
            })
        })
        .collect();
    let outcomes: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread must not panic"))
        .collect();
    assert!(
        outcomes
            .iter()
            .all(|o| *o == NegotiationDispatchOutcome::Replay),
        "both concurrent replays must be Replay: {outcomes:?}"
    );
    let session = shared.lock().expect("session lock must not be poisoned");
    assert_eq!(session.seen_nonce_count(), 1);
    assert_eq!(session.replay_detections(), 2);
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn stage_b_f1_2_threshold_limit_second_sees_closed() {
    // F1-2 (second half, REWORK-2 constraint): the concurrent
    // replay count is capped by the U-06 threshold. Two replays
    // are pre-loaded through the input path (count 2); two streams
    // then replay the registered negotiation nonce at once. The
    // first reaches the threshold (3) and closes the session; the
    // second enters the lock afterwards, sees Closed first, and is
    // answered SessionClosed — it must NOT count a third U-06.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let input_nonce = nonce();
    assert!(session
        .accept_input(Action::FileRead, generation, input_nonce, 1)
        .is_ok());
    assert_eq!(
        session.accept_input(Action::FileRead, generation, input_nonce, 2),
        Err(qfcore_protocol::InputRejection::NonceReplay)
    );
    assert_eq!(
        session.accept_input(Action::FileRead, generation, input_nonce, 3),
        Err(qfcore_protocol::InputRejection::NonceReplay)
    );
    assert_eq!(session.replay_detections(), 2);
    assert_eq!(session.state(), SessionState::InputReady);
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let frame_nonce = nonce();
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    assert_eq!(session.seen_nonce_count(), 2);
    let shared = Arc::new(Mutex::new(session));
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            let proposal = proposal.clone();
            std::thread::spawn(move || {
                barrier.wait();
                dispatch(
                    &shared,
                    NegotiationRole::Device,
                    &proposal,
                    generation,
                    session_id,
                    frame_nonce,
                )
            })
        })
        .collect();
    let outcomes: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread must not panic"))
        .collect();
    let replays = outcomes
        .iter()
        .filter(|o| **o == NegotiationDispatchOutcome::Replay)
        .count();
    let closed = outcomes
        .iter()
        .filter(|o| **o == NegotiationDispatchOutcome::SessionClosed)
        .count();
    assert_eq!(
        replays, 1,
        "exactly one replay reaches the threshold: {outcomes:?}"
    );
    assert_eq!(closed, 1, "the second thread must see Closed: {outcomes:?}");
    let session = shared.lock().expect("session lock must not be poisoned");
    assert_eq!(session.replay_detections(), 3);
    assert_eq!(session.seen_nonce_count(), 2);
    assert_eq!(session.state(), SessionState::Closed);
}

#[test]
fn stage_b_f2_3_clock_advance_inside_session_lock() {
    // F2-3: each thread advances the logical clock while holding
    // the session lock, then dispatches. Both advances apply
    // exactly once (no lost update) and both dispatches are judged
    // against the updated state: the first creates the record, the
    // second is a lawful repeat (ResendSelect). The advances are
    // 500 ms each so both dispatches stay inside the 2 s wait
    // window set by the first ACCEPT.
    let session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let shared = Arc::new(Mutex::new(session));
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            let proposal = proposal.clone();
            std::thread::spawn(move || {
                barrier.wait();
                let mut session = shared.lock().expect("session lock must not be poisoned");
                // The clock advance happens while the session lock
                // is held (B-02 / SB-RW1-02 B02-F2): never outside.
                session.advance_clock(500);
                session.receive_negotiation_frame(
                    NegotiationRole::Device,
                    &[1, 2],
                    &proposal,
                    generation,
                    session_id,
                    nonce(),
                    false,
                )
            })
        })
        .collect();
    let outcomes: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread must not panic"))
        .collect();
    assert!(
        outcomes
            .iter()
            .all(|o| matches!(o, NegotiationDispatchOutcome::Accept { sends: _ })),
        "both dispatches must ACCEPT: {outcomes:?}"
    );
    let session = shared.lock().expect("session lock must not be poisoned");
    assert_eq!(session.now_ms(), 1_000, "both 500 ms advances must apply");
    assert_eq!(session.seen_nonce_count(), 2);
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Selected)
    );
    assert_eq!(
        session
            .negotiation_record()
            .map(|record| record.sends[NegotiationSubtype::Select.index()]),
        Some(2)
    );
}

#[test]
fn stage_b_n_c7_send_budget_race() {
    // N-C7 (send budget): after the channel is OPEN (one Select
    // sent), two threads re-send the same Proposal with fresh
    // nonces. Both are lawful repeats within the 3-send budget
    // (sends 1 -> 2 -> 3). A third re-send then hits the cap:
    // AcceptValidateOnly (NoSend) — no send, no state change,
    // but the step-9 nonce submission still runs (STGB-ACC-01).
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    assert_eq!(session.seen_nonce_count(), 2);
    let shared = Arc::new(Mutex::new(session));
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            let proposal = proposal.clone();
            std::thread::spawn(move || {
                barrier.wait();
                let mut session = shared.lock().expect("session lock must not be poisoned");
                session.receive_negotiation_frame(
                    NegotiationRole::Device,
                    &[1, 2],
                    &proposal,
                    generation,
                    session_id,
                    nonce(),
                    false,
                )
            })
        })
        .collect();
    let outcomes: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread must not panic"))
        .collect();
    assert!(
        outcomes.iter().all(|o| *o
            == NegotiationDispatchOutcome::Accept {
                sends: vec![NegotiationSubtype::Select]
            }),
        "both re-sends must ACCEPT with ResendSelect: {outcomes:?}"
    );
    let mut session = shared.lock().expect("session lock must not be poisoned");
    assert_eq!(
        session
            .negotiation_record()
            .map(|record| record.sends[NegotiationSubtype::Select.index()]),
        Some(MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE)
    );
    assert_eq!(session.seen_nonce_count(), 4);
    // The third re-send is past the budget: validate-only — no
    // send, no record transition. But the decision is an ACCEPT,
    // so the step-9 submission still runs (STGB-ACC-01,
    // §6.2.12): the fresh nonce IS registered.
    let budget_nonce = nonce();
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        budget_nonce,
        false,
    );
    assert_eq!(outcome, NegotiationDispatchOutcome::AcceptValidateOnly);
    assert_eq!(
        session.seen_nonce_count(),
        5,
        "a validate-only ACCEPT must still register its nonce (ACC-01)"
    );
    assert_eq!(
        session
            .negotiation_record()
            .map(|record| record.sends[NegotiationSubtype::Select.index()]),
        Some(MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE),
        "the send count must stay at the cap"
    );
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Open)
    );
    assert_eq!(session.state(), SessionState::InputReady);
    // The same nonce again is now a replay (U-06): it was
    // registered by the validate-only ACCEPT above. Budget
    // exhaustion must not unconditionally end the exchange.
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        budget_nonce,
        false,
    );
    assert_eq!(outcome, NegotiationDispatchOutcome::Replay);
    assert_eq!(session.seen_nonce_count(), 5);
    assert_eq!(session.replay_detections(), 1);
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Open)
    );
}

#[test]
fn stage_b_neg_gate_09_reauth_vs_open_gate_race() {
    // NEG-GATE-09 / N-C7 (re-auth vs OPEN gate): one thread
    // re-authenticates (generation 1 -> 2) while another routes a
    // generation-1 Manifest frame through the router. The lock
    // serialises them, so the result is always one of the two
    // sequential histories: admitted before the re-auth
    // (FileAccepted, nonce consumed) or refused after it
    // (SESSION_EXPIRED, nonce untouched). No third outcome, no
    // half-admitted frame.
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    let (sender, receiver) = router_pair(&session);
    let wire = manifest_wire(&sender, &session);
    let seen_before = session.seen_nonce_count();
    assert_eq!(seen_before, 2);
    let shared = Arc::new(Mutex::new(session));
    let barrier = Arc::new(Barrier::new(2));
    let shared_b = Arc::clone(&shared);
    let barrier_b = Arc::clone(&barrier);
    let wire_b = wire.clone();
    let route_handle = std::thread::spawn(move || {
        barrier_b.wait();
        let mut session = shared_b.lock().expect("session lock must not be poisoned");
        // The receiver is thread-local to this thread; only the
        // session is shared. The nonce count is read inside the
        // lock, right after the route call: a later re-auth wipes
        // `seen_nonces`, so the final count cannot tell the two
        // histories apart — this pair can.
        let mut receiver = receiver;
        let route = session.route_file_control_frame(
            &mut receiver,
            &wire_b,
            None,
            NegotiationRole::Device,
            &[1, 2],
            false,
        );
        (route, session.seen_nonce_count())
    });
    let shared_a = Arc::clone(&shared);
    let barrier_a = Arc::clone(&barrier);
    let reauth_handle = std::thread::spawn(move || {
        barrier_a.wait();
        let mut session = shared_a.lock().expect("session lock must not be poisoned");
        recover_session(&mut session);
    });
    let (route, seen_at_route) = route_handle.join().expect("thread must not panic");
    reauth_handle.join().expect("thread must not panic");
    let session = shared.lock().expect("session lock must not be poisoned");
    assert_eq!(session.generation(), 2);
    assert!(session.negotiation_record().is_none());
    // The re-auth wipes `seen_nonces`, so the final count is 0 in
    // both histories; the pair observed inside the lock is what
    // distinguishes them.
    assert_eq!(session.seen_nonce_count(), 0);
    match route {
        FileControlRoute::FileAccepted(FileReceiveOutcome::AcceptedManifest) => {
            assert_eq!(
                seen_at_route,
                seen_before + 1,
                "an admitted frame must have consumed its nonce"
            );
        }
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false,
        } => {
            assert_eq!(
                seen_at_route, 0,
                "a refused frame must not have consumed its nonce (0 = post-reauth baseline)"
            );
        }
        other => panic!("unexpected route outcome in the race: {other:?}"),
    }
}

#[test]
fn stage_b_imp_r1_01_concurrent_repeat_select() {
    // IMP-R1-01 (a), device-side analogue: two threads re-send
    // the same Proposal (same exchange id, canonical content
    // identical, fresh nonces each) to an OPEN channel. Both are
    // lawful repeats: ACCEPT with ResendSelect, each registers its
    // new nonce, the channel stays OPEN. (The controller-side form
    // — a repeated Select to OPEN_PENDING_PEER — needs the send
    // side, which is out of Stage B scope; the linearisation rule
    // is the same: the second frame is judged against the updated
    // state, never against a stale step-8 ACCEPT.)
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let shared = Arc::new(Mutex::new(session));
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            let proposal = proposal.clone();
            std::thread::spawn(move || {
                barrier.wait();
                dispatch(
                    &shared,
                    NegotiationRole::Device,
                    &proposal,
                    generation,
                    session_id,
                    nonce(),
                )
            })
        })
        .collect();
    let outcomes: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread must not panic"))
        .collect();
    assert!(
        outcomes.iter().all(|o| *o
            == NegotiationDispatchOutcome::Accept {
                sends: vec![NegotiationSubtype::Select]
            }),
        "both lawful repeats must ACCEPT with ResendSelect: {outcomes:?}"
    );
    let session = shared.lock().expect("session lock must not be poisoned");
    assert_eq!(session.seen_nonce_count(), 4);
    assert_eq!(session.replay_detections(), 0);
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Open)
    );
    assert_eq!(
        session
            .negotiation_record()
            .map(|record| record.sends[NegotiationSubtype::Select.index()]),
        Some(MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE)
    );
}

#[test]
fn stage_b_imp_r1_01_concurrent_changed_exchange() {
    // IMP-R1-01 (b), device-side analogue: two threads at once —
    // one re-sends the original Proposal, the other a Proposal for
    // a different exchange id. The original is a lawful repeat
    // (ACCEPT, registers its nonce); the other exchange is an
    // E-DUP rejection (DuplicateContentChanged), keeps the state,
    // registers nothing. The order does not matter: the record
    // stays bound to the original exchange either way.
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    let session_id = session.session_id();
    let generation = session.generation();
    let original = build_proposal_body(R, session_id, generation, &[1, 2]);
    let other = build_proposal_body(R2, session_id, generation, &[1, 2]);
    let shared = Arc::new(Mutex::new(session));
    let barrier = Arc::new(Barrier::new(2));
    let bodies = [original, other];
    let handles: Vec<_> = bodies
        .into_iter()
        .map(|body| {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                dispatch(
                    &shared,
                    NegotiationRole::Device,
                    &body,
                    generation,
                    session_id,
                    nonce(),
                )
            })
        })
        .collect();
    let outcomes: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread must not panic"))
        .collect();
    let accepts = outcomes
        .iter()
        .filter(|o| matches!(o, NegotiationDispatchOutcome::Accept { .. }))
        .count();
    let dup = outcomes
        .iter()
        .filter(|o| {
            **o == NegotiationDispatchOutcome::RejectKeep {
                error: NegotiationError::DuplicateContentChanged,
            }
        })
        .count();
    assert_eq!(
        accepts, 1,
        "exactly one lawful repeat ACCEPTs: {outcomes:?}"
    );
    assert_eq!(
        dup, 1,
        "exactly one changed exchange is E-DUP rejected: {outcomes:?}"
    );
    let session = shared.lock().expect("session lock must not be poisoned");
    assert_eq!(session.seen_nonce_count(), 3);
    assert_eq!(session.replay_detections(), 0);
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Open)
    );
    assert_eq!(
        session
            .negotiation_record()
            .map(|record| record.negotiation_request_id),
        Some(Some(R))
    );
}

#[test]
fn stage_b_imp_r1_01_concurrent_late_select() {
    // IMP-R1-01 (d), device-side analogue: the wait has already
    // expired when two threads re-send the Proposal (fresh nonces
    // each). Both are E-TIMEOUT late rejections — no nonce is
    // registered, the exchange is NOT revived, the record stays
    // Selected and the session stays InputReady.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    assert_eq!(session.seen_nonce_count(), 1);
    session.advance_clock(2_001);
    assert_eq!(session.now_ms(), 2_001);
    let shared = Arc::new(Mutex::new(session));
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            let proposal = proposal.clone();
            std::thread::spawn(move || {
                barrier.wait();
                dispatch(
                    &shared,
                    NegotiationRole::Device,
                    &proposal,
                    generation,
                    session_id,
                    nonce(),
                )
            })
        })
        .collect();
    let outcomes: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread must not panic"))
        .collect();
    assert!(
        outcomes.iter().all(|o| *o
            == NegotiationDispatchOutcome::RejectKeep {
                error: NegotiationError::Timeout
            }),
        "both late re-sends must be Timeout: {outcomes:?}"
    );
    let session = shared.lock().expect("session lock must not be poisoned");
    assert_eq!(session.seen_nonce_count(), 1);
    assert_eq!(session.replay_detections(), 0);
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Selected)
    );
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn stage_b_n_c7_submit_vs_revoke_linearisation() {
    // N-C7 (submit vs revoke, design §12.1): one thread dispatches
    // a Proposal while another revokes the authorization. The lock
    // serialises them, so exactly one of the two sequential
    // histories holds: (a) the dispatch completed first — the
    // ACCEPT stands (its nonce stays registered; the completed
    // commit is not un-happened) and the revocation only closes
    // the session afterwards; (b) the revocation landed first —
    // the dispatch sees Closed and registers nothing. Either way
    // the session ends Closed with no record.
    let session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let frame_nonce = nonce();
    let shared = Arc::new(Mutex::new(session));
    let barrier = Arc::new(Barrier::new(2));
    let shared_d = Arc::clone(&shared);
    let barrier_d = Arc::clone(&barrier);
    let proposal_d = proposal.clone();
    let dispatch_handle = std::thread::spawn(move || {
        barrier_d.wait();
        dispatch(
            &shared_d,
            NegotiationRole::Device,
            &proposal_d,
            generation,
            session_id,
            frame_nonce,
        )
    });
    let shared_r = Arc::clone(&shared);
    let barrier_r = Arc::clone(&barrier);
    let revoke_handle = std::thread::spawn(move || {
        barrier_r.wait();
        let mut session = shared_r.lock().expect("session lock must not be poisoned");
        session
            .apply(SessionEvent::AuthorizationRevoked)
            .expect("revocation must apply");
    });
    let outcome = dispatch_handle.join().expect("thread must not panic");
    revoke_handle.join().expect("thread must not panic");
    let session = shared.lock().expect("session lock must not be poisoned");
    assert_eq!(session.state(), SessionState::Closed);
    assert!(session.negotiation_record().is_none());
    match outcome {
        NegotiationDispatchOutcome::Accept { .. } => {
            // History (a): the commit completed before the revoke;
            // its nonce stays registered.
            assert_eq!(session.seen_nonce_count(), 1);
            assert_eq!(session.replay_detections(), 0);
        }
        NegotiationDispatchOutcome::SessionClosed => {
            // History (b): the revoke landed first; nothing was
            // registered.
            assert_eq!(session.seen_nonce_count(), 0);
            assert_eq!(session.replay_detections(), 0);
        }
        other => panic!("unexpected outcome in the submit/revoke race: {other:?}"),
    }
}
