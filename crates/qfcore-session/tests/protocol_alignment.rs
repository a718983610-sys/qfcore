//! PROTOCOL-v1 <-> QFCT alignment locks (2026-12-13, docs/PROTOCOL-ALIGNMENT.md).
use qfcore_protocol::authorization::Capability;
use qfcore_session::wire::{capability_from_u8, capability_to_u8, is_known_type, msg, Reader};
use qfcore_session::ChannelKind;

#[test]
fn type_numbers_1_to_47_all_known_outside_rejected() {
    for kind in 1..=47u8 {
        // 8 CHANNEL_HELLO is reserved: registered but rejected (D-03).
        assert_eq!(is_known_type(kind), kind != 8, "type {kind}");
    }
    assert!(!is_known_type(0));
    assert!(!is_known_type(48));
    assert_eq!(msg::AUTH_REQ, 1);
    assert_eq!(msg::INPUT_RECEIPT, 47);
    let err = Reader::new(b"QFCT\x01\x30").err().expect("48 unknown");
    assert_eq!(err.protocol_code(), "MALFORMED_FRAME");
}

#[test]
fn capability_numbers_match_protocol_doc() {
    let table = [
        (Capability::ViewDesktop, 1),
        (Capability::InputKeyboard, 2),
        (Capability::InputPointer, 3),
        (Capability::ClipboardRead, 4),
        (Capability::ClipboardWrite, 5),
        (Capability::FileRead, 6),
        (Capability::FileWrite, 7),
        (Capability::AutomationExecute, 8),
        (Capability::AudioListen, 9),
    ];
    for (cap, n) in table {
        assert_eq!(capability_to_u8(cap), n);
        assert_eq!(capability_from_u8(n).unwrap(), cap);
    }
    assert!(!Capability::AutomationExecute.is_grantable_in_v1());
    assert!(capability_from_u8(10).is_err());
}

#[test]
fn four_channels_input_independent() {
    assert_eq!(ChannelKind::ALL.len(), 4);
    assert_eq!(ChannelKind::Control.as_u8(), 0);
    assert_eq!(ChannelKind::Desktop.as_u8(), 1);
    assert_eq!(ChannelKind::Input.as_u8(), 2);
    assert_eq!(ChannelKind::File.as_u8(), 3);
    assert!(ChannelKind::Desktop.is_lossy());
    assert!(!ChannelKind::Input.is_lossy(), "input is reliable ordered");
    assert!(ChannelKind::Control.qos_priority() > ChannelKind::Input.qos_priority());
    assert!(ChannelKind::Input.qos_priority() > ChannelKind::Desktop.qos_priority());
    assert!(ChannelKind::Desktop.qos_priority() > ChannelKind::File.qos_priority());
}

#[test]
fn protocol_doc_registers_qfct_and_input_channel() {
    let doc = include_str!("../../../docs/PROTOCOL-v1.md");
    for needle in [
        "独立的可靠、有序输入通道",
        "audio.listen",
        "47 INPUT_RECEIPT",
        "31 LEASE_RENEW_REQ",
        "不代表 Wire Protocol 正式 1.0",
    ] {
        assert!(doc.contains(needle), "PROTOCOL-v1 missing: {needle}");
    }
}
