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
}
