//! Offline CPU measurement, no network or desktop capture.
//! cargo run -p qfcore-e2e --example desktop_media -- 640 360 90 [decode]
use qfcore_agent::capture::{DisplayId, RawFrame};
use qfcore_agent::probe_software_h264;
use qfcore_controller::frame_codec::{EncodedFrame, FrameDecoder, CODEC_H264};
use std::time::Instant;

fn stats(label: &str, mut times: Vec<f64>) {
    let first = times.remove(0);
    times.sort_by(f64::total_cmp);
    let total: f64 = times.iter().sum();
    println!(
        "{label} first_ms={first:.3} p50_ms={:.3} p95_ms={:.3} steady_fps={:.3}",
        times[times.len() / 2],
        times[(times.len() * 95).div_ceil(100) - 1],
        1000.0 * times.len() as f64 / total
    );
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let number = |index: usize, default: u32| {
        args.get(index)
            .map_or(default, |s| s.parse().expect("integer"))
    };
    let (width, height, count) = (number(1, 640), number(2, 360), number(3, 90));
    assert!((64..=3840).contains(&width) && (64..=2160).contains(&height));
    assert!(width.is_multiple_of(2) && height.is_multiple_of(2) && (2..=10000).contains(&count));
    let decode = args.get(4).map(String::as_str) == Some("decode");
    let mut encoder = probe_software_h264().expect("FFmpeg with libx264 is required");
    let mut decoder = FrameDecoder::new();
    let mut raw = RawFrame {
        display: DisplayId(0),
        width,
        height,
        stride: width as usize * 4,
        bgra: vec![255; (width * height * 4) as usize],
        captured_at_ms: 0,
    };
    let mut encode_times = Vec::new();
    let mut decode_times = Vec::new();
    let mut bytes = 0;
    println!("test_pattern=true real_host=false hardware_encoder=false width={width} height={height} frames={count} decode={decode}");
    for i in 0..count {
        raw.captured_at_ms = u64::from(i) * 1000 / 60;
        // Alternate an easily identifiable 64 x 64 patch without changing resolution.
        let color = if i % 2 == 0 {
            [20, 30, 230, 255]
        } else {
            [10, 230, 20, 255]
        };
        for row in raw.bgra.chunks_mut(raw.stride).take(64) {
            for p in row[..64 * 4].as_chunks_mut::<4>().0 {
                p.copy_from_slice(&color);
            }
        }
        let start = Instant::now();
        let packet = encoder.encode(&raw).expect("encode");
        encode_times.push(start.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(packet.codec, CODEC_H264);
        assert!(!packet.payload.is_empty());
        bytes += packet.payload.len();
        if decode {
            let wire = EncodedFrame {
                display: qfcore_protocol::display_compat::DisplayId(0),
                seq: packet.frame_seq,
                width,
                height,
                keyframe: packet.keyframe,
                base_seq: if packet.keyframe {
                    None
                } else {
                    packet.frame_seq.checked_sub(1)
                },
                codec: packet.codec,
                payload: packet.payload,
            };
            let start = Instant::now();
            let frame = decoder.decode(&wire).expect("decode");
            decode_times.push(start.elapsed().as_secs_f64() * 1000.0);
            assert_eq!(frame.bgra.len(), raw.bgra.len());
            let offset = 32 * raw.stride + 32 * 4;
            for (actual, want) in frame.bgra[offset..offset + 3].iter().zip(&color) {
                assert!(
                    actual.abs_diff(*want) < 25,
                    "decoded patch did not change at frame {i}"
                );
            }
        }
    }
    println!(
        "encoded_bytes={bytes} verified_pictures={}",
        decode_times.len()
    );
    stats("encode", encode_times);
    if decode {
        stats("decode", decode_times);
    }
}
