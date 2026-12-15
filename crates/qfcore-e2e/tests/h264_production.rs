//! Production H.264 path: agent media pipeline encode → controller decode.
//!
//! Hardware is asserted only when the probe selected a hardware encoder
//! id. A machine without a usable device must land on libx264 or, if
//! ffmpeg cannot run, on diff-rle, and must say so.

use qfcore_agent::capture::{DisplayId, RawFrame};
use qfcore_agent::{CodecKind, FrameEncoder, MediaPipeline};
use qfcore_controller::frame_codec::{DecodedFrame, EncodedFrame as ControllerFrame};
use qfcore_controller::frame_codec::{FrameDecoder, CODEC_H264};

fn solid(fill: [u8; 4], at: u64) -> RawFrame {
    let (width, height) = (32u32, 24u32);
    RawFrame {
        display: DisplayId(0),
        width,
        height,
        stride: width as usize * 4,
        bgra: fill.to_vec().repeat((width * height) as usize),
        captured_at_ms: at,
    }
}

fn close_enough(got: &[u8], want: &[u8]) -> bool {
    got.len() == want.len()
        && got
            .chunks(4)
            .zip(want.chunks(4))
            .all(|(g, w)| g.iter().zip(w).take(3).all(|(a, b)| a.abs_diff(*b) <= 8))
}

#[test]
fn production_chain_roundtrips_or_stays_on_diff_rle() {
    let mut pipeline = MediaPipeline::with_default_chain().expect("chain");
    let kind = pipeline.selection().kind;
    let backend = pipeline.selection().backend;
    let degraded = pipeline.selection().degraded;
    let red = solid([0, 0, 255, 255], 0);
    let green = solid([0, 255, 0, 255], 16);
    match kind {
        CodecKind::HardwareH264 | CodecKind::SoftwareH264 => {
            if kind == CodecKind::HardwareH264 {
                assert!(!degraded);
                let name = backend.expect("hardware encoder id");
                assert_ne!(name, "libx264");
                assert_ne!(name, "diff-rle");
            } else {
                assert!(degraded, "software H.264 is a recorded fallback");
                assert_eq!(backend, Some("libx264"));
            }
            let first = pipeline.encode(&red).expect("encode keyframe");
            let second = pipeline.encode(&green).expect("encode delta");
            assert_eq!(first.codec, CODEC_H264);
            assert!(first.keyframe);
            let mut decoder = FrameDecoder::new();
            let picture = decoder
                .decode(&ControllerFrame {
                    display: qfcore_protocol::display_compat::DisplayId(0),
                    seq: first.frame_seq,
                    width: first.width,
                    height: first.height,
                    keyframe: first.keyframe,
                    base_seq: None,
                    codec: first.codec,
                    payload: first.payload,
                })
                .expect("decode keyframe");
            assert_picture(&picture, &red.bgra);
            let picture = decoder
                .decode(&ControllerFrame {
                    display: qfcore_protocol::display_compat::DisplayId(0),
                    seq: second.frame_seq,
                    width: second.width,
                    height: second.height,
                    keyframe: second.keyframe,
                    base_seq: Some(first.frame_seq),
                    codec: second.codec,
                    payload: second.payload,
                })
                .expect("decode delta");
            assert_picture(&picture, &green.bgra);
            assert!(
                !close_enough(&picture.bgra, &red.bgra),
                "second picture collapsed to the first"
            );
        }
        CodecKind::DiffRle => {
            assert!(degraded);
            assert!(!kind.is_hardware());
            assert_eq!(backend, Some("diff-rle"));
            let frame = pipeline.encode(&red).expect("diff-rle");
            assert_eq!(frame.codec, 1);
            assert_ne!(frame.codec, CODEC_H264);
        }
    }
}

fn assert_picture(picture: &DecodedFrame, expected: &[u8]) {
    assert_eq!(picture.bgra.len(), expected.len());
    assert!(
        close_enough(&picture.bgra, expected),
        "decoded picture is not the encoded solid"
    );
}
