//! P1-08 multi-display / DPI runtime semantics: per-display frame
//! streams and seq spaces, mixed-scale coordinate round-trips,
//! negative-origin input landing, hotplug baseline rebuild.

use qfcore_agent::capture::{
    DisplayId, DisplayInfo, EnumeratedOutput, HotplugIds, MockCaptureBackend, Scale,
};
use qfcore_agent::codec::{DiffRleDecoder, DiffRleEncoder};
use qfcore_agent::files::{AllowlistPathPolicy, FileService};
use qfcore_agent::input::{InputEvent, MockInputBackend, MouseButton, SequencedInput};
use qfcore_agent::privacy::{MockScreenPower, PrivacyLock};
use qfcore_agent::{Agent, AgentConfig};
use qfcore_protocol::display_compat::{DisplaySet, LogicalPoint, PhysicalPoint};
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

/// Left display at negative origin, 125%; primary 100%; right 150%.
fn layout() -> Vec<DisplayInfo> {
    vec![
        DisplayInfo {
            id: DisplayId(2),
            origin_x: -160,
            origin_y: 0,
            width_px: 160,
            height_px: 200,
            scale: Scale::from_percent(125).unwrap(),
        },
        DisplayInfo {
            id: DisplayId(0),
            origin_x: 0,
            origin_y: 0,
            width_px: 320,
            height_px: 200,
            scale: Scale::unity(),
        },
        DisplayInfo {
            id: DisplayId(1),
            origin_x: 320,
            origin_y: 0,
            width_px: 240,
            height_px: 200,
            scale: Scale::from_percent(150).unwrap(),
        },
    ]
}

type TestAgent = Agent<
    MockCaptureBackend,
    MockInputBackend,
    DiffRleEncoder,
    MockScreenPower,
    AllowlistPathPolicy,
    qfcore_agent::MockClipboard,
>;

fn make_agent() -> TestAgent {
    let root = std::env::temp_dir().join(format!("qfcore-screen-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&root);
    let config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "test-device");
    let mut agent = Agent::new(
        config,
        MockCaptureBackend::with_displays(layout()),
        MockInputBackend::default(),
        DiffRleEncoder::new(),
        PrivacyLock::new(MockScreenPower::default()),
        FileService::new(
            AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root))
                .unwrap(),
        ),
        qfcore_agent::MockClipboard::new(),
    )
    .unwrap();
    agent.register().unwrap();
    agent.accept_session([1; 16], 1, false, 30_000, 0).unwrap();
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    agent
}

#[test]
fn mixed_scale_coordinate_round_trip_per_display() {
    let set = DisplaySet::new(layout()).unwrap();
    // 125% negative-origin display: logical (64,40) -> physical
    // (-160 + 80, 50); round-trip within 1 px.
    let physical = set
        .to_physical(DisplayId(2), LogicalPoint { x: 64, y: 40 })
        .unwrap();
    assert_eq!(physical, PhysicalPoint { x: -80, y: 50 });
    let back = set.to_logical(DisplayId(2), physical).unwrap();
    assert_eq!(back, LogicalPoint { x: 64, y: 40 });
    // 150% right display.
    let physical = set
        .to_physical(DisplayId(1), LogicalPoint { x: 100, y: 60 })
        .unwrap();
    assert_eq!(physical, PhysicalPoint { x: 470, y: 90 });
    assert_eq!(
        set.to_logical(DisplayId(1), physical).unwrap(),
        LogicalPoint { x: 100, y: 60 }
    );
    // Cross-display logical conversion goes through physical space.
    let crossed = set
        .logical_to_logical(DisplayId(2), LogicalPoint { x: 127, y: 0 }, DisplayId(0))
        .unwrap_err();
    assert!(matches!(
        crossed,
        qfcore_protocol::display_compat::CoordinateError::OutsideDisplay
    ));
}

#[test]
fn per_display_streams_have_independent_seq_and_baseline() {
    let mut agent = make_agent();
    agent.select_display(DisplayId(1), true, 0).unwrap();
    agent.select_display(DisplayId(2), true, 0).unwrap();
    assert_eq!(
        agent.selected_displays(),
        vec![DisplayId(0), DisplayId(1), DisplayId(2)]
    );
    let mut decoder = DiffRleDecoder::new();
    for tick in 0..3u64 {
        let frames = agent.pump_frames(tick * 33).unwrap();
        assert_eq!(frames.len(), 3, "one frame per selected display");
        for frame in &frames {
            assert_eq!(frame.frame_seq, tick, "independent seq per display");
            assert_eq!(frame.keyframe, tick == 0);
            let decoded = decoder.decode(frame).unwrap();
            let info = layout()
                .into_iter()
                .find(|d| d.id == frame.display)
                .unwrap();
            assert_eq!(decoded.len(), (info.width_px * info.height_px * 4) as usize);
        }
    }
    // Deselecting stops only that stream.
    agent.select_display(DisplayId(1), false, 0).unwrap();
    let frames = agent.pump_frames(99).unwrap();
    assert_eq!(frames.len(), 2);
    assert!(frames.iter().all(|f| f.display != DisplayId(1)));
    // Unknown display refused.
    assert!(agent.select_display(DisplayId(9), true, 0).is_err());
}

#[test]
fn negative_origin_input_lands_and_outside_is_refused() {
    let mut agent = make_agent();
    // Click on the 125% left display at physical (-80, 50).
    agent
        .handle_input(
            SequencedInput {
                generation: 1,
                input_seq: 1,
                display: Some(DisplayId(2)),
                event: InputEvent::MouseButton {
                    x: -80,
                    y: 50,
                    button: MouseButton::Left,
                    down: true,
                },
            },
            0,
        )
        .unwrap();
    assert_eq!(agent.input_backend().pointer, (-80, 50));
    assert!(agent.input_backend().pressed_buttons.contains("left"));
    // Landing outside the claimed display: refused, not injected,
    // sequence not consumed.
    assert!(agent
        .handle_input(
            SequencedInput {
                generation: 1,
                input_seq: 2,
                display: Some(DisplayId(2)),
                event: InputEvent::MouseMove { x: 10, y: 50 },
            },
            0,
        )
        .is_err());
    assert_eq!(agent.input_backend().pointer, (-80, 50));
    // Same seq with a valid landing on the primary succeeds.
    agent
        .handle_input(
            SequencedInput {
                generation: 1,
                input_seq: 2,
                display: Some(DisplayId(0)),
                event: InputEvent::MouseMove { x: 10, y: 50 },
            },
            0,
        )
        .unwrap();
    assert_eq!(agent.input_backend().pointer, (10, 50));
}

#[test]
fn hotplug_rebuilds_baseline_and_falls_back_to_primary() {
    let mut agent = make_agent();
    agent.select_display(DisplayId(1), true, 0).unwrap();
    let frames = agent.pump_frames(0).unwrap();
    assert_eq!(frames.len(), 2);
    assert!(frames.iter().all(|f| f.keyframe));
    let frames = agent.pump_frames(33).unwrap();
    assert!(frames.iter().all(|f| !f.keyframe && f.frame_seq == 1));

    // Resolution+scale change on display 1, display 2 unplugged.
    let mut new_layout = layout();
    new_layout.retain(|d| d.id != DisplayId(2));
    for d in &mut new_layout {
        if d.id == DisplayId(1) {
            d.width_px = 320;
            d.scale = Scale::from_percent(125).unwrap();
        }
    }
    agent.capture_mut().set_displays(new_layout);
    let event = agent.refresh_displays().unwrap().expect("change detected");
    assert_eq!(event.removed, vec![DisplayId(2)]);
    assert_eq!(event.changed, vec![DisplayId(1)]);
    assert!(event.generation > 1);
    // Changed display restarts seq 0 keyframe; primary continues.
    let frames = agent.pump_frames(66).unwrap();
    let changed = frames.iter().find(|f| f.display == DisplayId(1)).unwrap();
    assert!(changed.keyframe && changed.frame_seq == 0 && changed.width == 320);
    let primary = frames.iter().find(|f| f.display == DisplayId(0)).unwrap();
    assert!(!primary.keyframe && primary.frame_seq == 2);

    // Unplug everything except primary while only display 1 was
    // selected: selection falls back to primary, never empty.
    agent.select_display(DisplayId(0), false, 0).unwrap();
    agent.capture_mut().set_displays(vec![layout()[1]]);
    let event = agent.refresh_displays().unwrap().expect("unplug");
    assert_eq!(event.removed, vec![DisplayId(1)]);
    assert_eq!(agent.selected_displays(), vec![DisplayId(0)]);
    let frames = agent.pump_frames(99).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].display, DisplayId(0));
}

fn enumerated(key: &[u8], x: i32, w: u32) -> EnumeratedOutput {
    EnumeratedOutput {
        continuity_key: key.to_vec(),
        origin_x: x,
        origin_y: 0,
        width_px: w,
        height_px: 200,
        scale: Scale::unity(),
    }
}

#[test]
fn simulated_replug_retires_the_old_id_and_does_not_select_the_new_one() {
    // Enumeration identity only. This does not plug or unplug a
    // physical monitor and is not physical hotplug evidence.
    let mut ids = HotplugIds::new();
    let before = ids
        .assign(&[
            enumerated(b"primary", 0, 320),
            enumerated(b"secondary", 320, 240),
        ])
        .unwrap();
    assert_eq!(before[0].id, DisplayId(0));
    assert_eq!(before[1].id, DisplayId(1));
    let mut agent = make_agent();
    agent.capture_mut().set_displays(before.clone());
    agent.select_display(DisplayId(1), true, 0).unwrap();
    assert_eq!(agent.selected_displays(), vec![DisplayId(0), DisplayId(1)]);

    let removed = ids.assign(&[enumerated(b"primary", 0, 320)]).unwrap();
    assert_eq!(removed[0].id, DisplayId(0));
    agent.capture_mut().set_displays(removed);
    let event = agent.refresh_displays().unwrap().expect("removal");
    assert_eq!(event.removed, vec![DisplayId(1)]);
    assert!(event.added.is_empty());
    assert_eq!(agent.selected_displays(), vec![DisplayId(0)]);

    let restored = ids
        .assign(&[
            enumerated(b"primary", 0, 320),
            enumerated(b"secondary", 320, 240),
        ])
        .unwrap();
    let new_id = restored.iter().find(|d| d.origin_x == 320).unwrap().id;
    assert_ne!(new_id, DisplayId(1));
    agent.capture_mut().set_displays(restored);
    let event = agent.refresh_displays().unwrap().expect("return");
    assert_eq!(event.added, vec![new_id]);
    assert!(!event.removed.contains(&DisplayId(0)));
    assert_eq!(agent.selected_displays(), vec![DisplayId(0)]);
    assert!(!agent.selected_displays().contains(&new_id));
    assert!(!agent.selected_displays().contains(&DisplayId(1)));
}

#[test]
fn selection_is_session_scoped_and_reset_on_close_and_reaccept() {
    // A-09/A-17: displays selected by one controller must not
    // keep streaming into the next session (lease expiry, close
    // and revoke all funnel through the same reset).
    let mut agent = make_agent();
    agent.select_display(DisplayId(1), true, 0).unwrap();
    agent.select_display(DisplayId(2), true, 0).unwrap();
    assert_eq!(agent.selected_displays().len(), 3);
    agent.end_session().unwrap();
    assert_eq!(
        agent.selected_displays(),
        vec![DisplayId(0)],
        "close resets selection to primary only"
    );
    agent.accept_session([2; 16], 1, false, 30_000, 0).unwrap();
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    assert_eq!(agent.selected_displays(), vec![DisplayId(0)]);
    let frames = agent.pump_frames(0).unwrap();
    assert_eq!(frames.len(), 1, "next session streams primary only");
    assert_eq!(frames[0].display, DisplayId(0));
    // Transport loss (recovery window) also resets: the fresh
    // controller re-selects explicitly after recovery.
    agent.select_display(DisplayId(1), true, 0).unwrap();
    agent.on_transport_lost();
    assert_eq!(agent.selected_displays(), vec![DisplayId(0)]);
}
