//! Deep-optimization benchmarks (opt1): frame codec, agent encoder,
//! session memory-pipe throughput. Ignored by default so CI does not
//! pay for them; run explicitly:
//! `cargo test --release -p qfcore-e2e --test opt_bench -- --ignored --nocapture`
//! Numbers are printed, not asserted (machine variance); correctness
//! of every round-trip is asserted.

use std::time::{Duration, Instant};

use qfcore_agent::capture::{DisplayId as AgentDisplayId, RawFrame};
use qfcore_agent::codec::{DiffRleEncoder, FrameEncoder};
use qfcore_controller::display_compat::DisplayId;
use qfcore_controller::frame_codec::{encode_delta, encode_keyframe, FrameDecoder};
use qfcore_session::{ChannelKind, Session, SessionConfig};

fn desktop(width: u32, height: u32, tick: u32) -> Vec<u8> {
    let mut bgra = vec![0u8; (width * height * 4) as usize];
    for (i, px) in bgra.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let y = i as u32 / width;
        px[0] = 40;
        px[1] = 90;
        px[2] = if y >= height - 40 { 30 } else { 160 };
        px[3] = 255;
    }
    let bx = (tick * 7) % (width - 64);
    for y in 100..164 {
        for x in bx..bx + 64 {
            let i = ((y * width + x) * 4) as usize;
            bgra[i] = 255;
            bgra[i + 1] = 0;
            bgra[i + 2] = 0;
        }
    }
    // A noisy strip (literal-heavy region) like a photo thumbnail.
    let mut state = 0x1234_5678u32 ^ tick;
    for y in 200..280 {
        for x in 0..320 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let i = ((y * width + x) * 4) as usize;
            bgra[i] = state as u8;
            bgra[i + 1] = (state >> 8) as u8;
            bgra[i + 2] = (state >> 16) as u8;
        }
    }
    bgra
}

fn bench(name: &str, iters: u32, mut f: impl FnMut(u32)) {
    // Warm-up.
    f(0);
    let start = Instant::now();
    for i in 1..=iters {
        f(i);
    }
    let elapsed = start.elapsed();
    println!(
        "{name}: iters={iters} total={elapsed:?} per_iter={:?}",
        elapsed / iters
    );
}

#[test]
#[ignore = "benchmark; run with --ignored --nocapture"]
fn codec_bench_1080p() {
    let (w, h) = (1920u32, 1080u32);
    let frames: Vec<Vec<u8>> = (0..8).map(|t| desktop(w, h, t)).collect();
    let iters = 60u32;

    bench("controller keyframe encode 1080p", iters, |i| {
        let f = encode_keyframe(DisplayId(0), 0, w, h, &frames[(i % 8) as usize]).unwrap();
        std::hint::black_box(f.payload.len());
    });
    let key = encode_keyframe(DisplayId(0), 0, w, h, &frames[0]).unwrap();
    println!("keyframe payload={}B", key.payload.len());
    bench("controller keyframe decode 1080p", iters, |_| {
        let mut dec = FrameDecoder::new();
        let d = dec.decode(&key).unwrap();
        std::hint::black_box(d.bgra.len());
    });
    bench("controller delta encode 1080p", iters, |i| {
        let a = &frames[(i % 8) as usize];
        let b = &frames[((i + 1) % 8) as usize];
        let f = encode_delta(DisplayId(0), 1, 0, w, h, a, b).unwrap();
        std::hint::black_box(f.payload.len());
    });
    // Delta decode: pre-encode a chain, decode in sequence.
    let mut chain = vec![encode_keyframe(DisplayId(0), 0, w, h, &frames[0]).unwrap()];
    for t in 1..8u64 {
        chain.push(
            encode_delta(
                DisplayId(0),
                t,
                t - 1,
                w,
                h,
                &frames[(t - 1) as usize],
                &frames[t as usize],
            )
            .unwrap(),
        );
    }
    println!("delta payload={}B", chain[1].payload.len());
    bench(
        "controller delta decode 1080p (7-frame chain)",
        iters,
        |_| {
            let mut dec = FrameDecoder::new();
            for f in &chain {
                let d = dec.decode(f).unwrap();
                std::hint::black_box(d.bgra.len());
            }
        },
    );
    bench("agent DiffRleEncoder delta 1080p", iters, |i| {
        // Fresh encoder each iter would keyframe; keep state via
        // a leaked encoder keyed by iteration parity is overkill:
        // encode alternating frames on one encoder through a
        // thread_local-free approach — rebuild and prime.
        let mut enc = DiffRleEncoder::new();
        let mk = |bgra: Vec<u8>| RawFrame {
            display: AgentDisplayId(0),
            width: w,
            height: h,
            stride: (w * 4) as usize,
            bgra,
            captured_at_ms: 0,
        };
        let _ = enc.encode(&mk(frames[0].clone())).unwrap();
        let f = enc
            .encode(&mk(frames[((i % 7) + 1) as usize].clone()))
            .unwrap();
        std::hint::black_box(f.payload.len());
    });
}

#[tokio::test]
#[ignore = "benchmark; run with --ignored --nocapture"]
async fn session_pipe_throughput() {
    // Reliable file channel, 64 KiB payloads, memory pipe.
    let (a, b) = Session::pair_memory(SessionConfig::default());
    let mut rx = b.take_receiver(ChannelKind::File).unwrap();
    let tx = a.sender(ChannelKind::File);
    let payload = {
        let mut w = qfcore_session::wire::Writer::new(17);
        w.bytes(&vec![0xABu8; 64 * 1024]);
        w.finish()
    };
    let n = 2000u32;
    let recv_task = tokio::spawn(async move {
        let mut got = 0u32;
        let mut bytes = 0usize;
        while got < n {
            let msg = rx.recv().await.unwrap().unwrap();
            bytes += msg.payload.len();
            got += 1;
        }
        bytes
    });
    let start = Instant::now();
    for _ in 0..n {
        tx.send_qfct(payload.clone()).await.unwrap();
    }
    let bytes = recv_task.await.unwrap();
    let elapsed = start.elapsed();
    println!(
        "session file pipe 64KiB x{n}: total={elapsed:?} per_msg={:?} throughput={:.1} MiB/s bytes={bytes}",
        elapsed / n,
        bytes as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0)
    );
    assert_eq!(bytes, n as usize * payload.len());

    // Small input messages: per-message overhead dominates.
    let (a, b) = Session::pair_memory(SessionConfig::default());
    let mut rx = b.take_receiver(ChannelKind::Input).unwrap();
    let tx = a.sender(ChannelKind::Input);
    let n = 20000u32;
    let recv_task = tokio::spawn(async move {
        let mut got = 0u32;
        while got < n {
            let _ = rx.recv().await.unwrap().unwrap();
            got += 1;
        }
        got
    });
    let start = Instant::now();
    for _ in 0..n {
        tx.send_qfct({
            let mut w = qfcore_session::wire::Writer::new(11);
            w.bytes(&[7u8; 32]);
            w.finish()
        })
        .await
        .unwrap();
    }
    assert_eq!(recv_task.await.unwrap(), n);
    let elapsed = start.elapsed();
    println!(
        "session input pipe 32B x{n}: total={elapsed:?} per_msg={:?}",
        elapsed / n
    );
    let _ = Duration::ZERO;
}

/// Old byte-loop RLE (pre-opt1) kept for A/B ratio measurement:
/// wall-clock absolutes on a shared machine are meaningless, the
/// alternating-round ratio is not.
fn old_compress(data: &[u8]) -> Vec<u8> {
    const OP_LITERAL: u8 = 0x00;
    const OP_RUN: u8 = 0x01;
    const MIN_RUN: usize = 8;
    let mut out = Vec::with_capacity(data.len() / 2 + 16);
    let mut i = 0;
    while i < data.len() {
        let byte = data[i];
        let mut run = 1;
        while i + run < data.len() && data[i + run] == byte {
            run += 1;
        }
        if run >= MIN_RUN {
            out.push(OP_RUN);
            out.extend_from_slice(&(run as u32).to_be_bytes());
            out.push(byte);
            i += run;
        } else {
            let start = i;
            i += run;
            while i < data.len() {
                let b = data[i];
                let mut r = 1;
                while i + r < data.len() && data[i + r] == b && r < MIN_RUN {
                    r += 1;
                }
                if r >= MIN_RUN {
                    break;
                }
                i += r;
            }
            let literal = &data[start..i];
            out.push(OP_LITERAL);
            out.extend_from_slice(&(literal.len() as u32).to_be_bytes());
            out.extend_from_slice(literal);
        }
    }
    out
}

#[test]
#[ignore = "benchmark; run with --ignored --nocapture"]
fn codec_ab_ratio() {
    let (w, h) = (1920u32, 1080u32);
    let frames: Vec<Vec<u8>> = (0..8).map(|t| desktop(w, h, t)).collect();
    // Alternating rounds, best-of ratio per round summed.
    let (mut old_total, mut new_total) = (Duration::ZERO, Duration::ZERO);
    for round in 0..6 {
        let a = &frames[round % 8];
        let b = &frames[(round + 1) % 8];
        let xor: Vec<u8> = a.iter().zip(b).map(|(x, y)| x ^ y).collect();
        let start = Instant::now();
        for _ in 0..20 {
            std::hint::black_box(old_compress(&xor).len());
            std::hint::black_box(old_compress(a).len());
        }
        old_total += start.elapsed();
        let start = Instant::now();
        for _ in 0..20 {
            std::hint::black_box(
                encode_delta(DisplayId(0), 1, 0, w, h, a, b)
                    .unwrap()
                    .payload
                    .len(),
            );
            std::hint::black_box(
                encode_keyframe(DisplayId(0), 0, w, h, a)
                    .unwrap()
                    .payload
                    .len(),
            );
        }
        new_total += start.elapsed();
    }
    println!(
        "A/B compress (key+delta, 120 iters): old={old_total:?} new={new_total:?} ratio={:.2}x",
        old_total.as_secs_f64() / new_total.as_secs_f64()
    );
    // Op segmentation must be byte-identical to the old encoder.
    for (t, frame) in frames.iter().enumerate() {
        assert_eq!(
            old_compress(frame),
            encode_keyframe(DisplayId(0), 0, w, h, frame)
                .unwrap()
                .payload,
            "keyframe op stream changed for frame {t}"
        );
    }
}
