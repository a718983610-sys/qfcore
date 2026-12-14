//! P1-01: session/wire capacities must alias the central budget.
use qfcore_protocol::budget;
use qfcore_session::wire;
use qfcore_session::{
    DEFAULT_DESKTOP_QUEUE_CAPACITY, DEFAULT_EVENT_CAPACITY, DEFAULT_QUEUE_CAPACITY,
};

#[test]
fn session_capacities_alias_central_budget() {
    assert_eq!(DEFAULT_EVENT_CAPACITY, budget::EVENT_QUEUE_CAPACITY);
    assert_eq!(DEFAULT_QUEUE_CAPACITY, budget::CHANNEL_QUEUE_CAPACITY);
    assert_eq!(
        DEFAULT_DESKTOP_QUEUE_CAPACITY,
        budget::DESKTOP_QUEUE_CAPACITY
    );
    assert_eq!(wire::MAX_DESKTOP_RAW_BYTES, budget::MAX_DESKTOP_RAW_BYTES);
    assert_eq!(
        wire::MAX_DESKTOP_ENCODED_BYTES,
        budget::MAX_DESKTOP_ENCODED_BYTES
    );
    assert_eq!(
        wire::CLIPBOARD_TEXT_MAX_BYTES,
        budget::CLIPBOARD_TEXT_MAX_BYTES
    );
    assert_eq!(
        wire::CLIPBOARD_IMAGE_MAX_BYTES,
        budget::CLIPBOARD_IMAGE_MAX_BYTES
    );
    assert_eq!(
        wire::CLIPBOARD_FILE_LIST_MAX_BYTES,
        budget::CLIPBOARD_FILE_LIST_MAX_BYTES
    );
}

#[test]
fn quic_limits_mirror_central_budget_c01() {
    // Transport is decoupled from protocol; pin the mirrors equal
    // so the C-01 limits cannot drift apart.
    assert_eq!(
        qfcore_transport::QUIC_MAX_CONCURRENT_BIDI_STREAMS,
        budget::QUIC_MAX_CONCURRENT_BIDI_STREAMS
    );
    assert_eq!(
        qfcore_transport::QUIC_STREAM_RECEIVE_WINDOW_BYTES,
        budget::QUIC_STREAM_RECEIVE_WINDOW_BYTES
    );
    assert_eq!(
        qfcore_transport::QUIC_RECEIVE_WINDOW_BYTES,
        budget::QUIC_RECEIVE_WINDOW_BYTES
    );
    assert_eq!(
        qfcore_transport::QUIC_SEND_WINDOW_BYTES,
        budget::QUIC_SEND_WINDOW_BYTES
    );
}

#[test]
fn channel_queue_byte_caps_alias_central_budget_c03() {
    use qfcore_session::ChannelKind;
    assert_eq!(
        ChannelKind::Control.default_queue_max_bytes(),
        budget::CONTROL_QUEUE_MAX_BYTES
    );
    assert_eq!(
        ChannelKind::Desktop.default_queue_max_bytes(),
        budget::DESKTOP_QUEUE_MAX_BYTES
    );
    assert_eq!(
        ChannelKind::Input.default_queue_max_bytes(),
        budget::INPUT_QUEUE_MAX_BYTES
    );
    assert_eq!(
        ChannelKind::File.default_queue_max_bytes(),
        budget::FILE_QUEUE_MAX_BYTES
    );
    // Server worst case (all permits, stalled flooding peers)
    // stays inside the documented bound, not ~139 GiB.
    // Const block: a runtime assert on this constant is
    // clippy::assertions_on_constants (same pin, fails the build).
    const { assert!(budget::SERVER_CONNECTION_BUDGET_BYTES <= 1024 * 1024 * 1024) };
}
