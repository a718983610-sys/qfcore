//! Sprint 05 P0-2 dual-process file-transfer peer (experiment only).
//!
//! Two real processes talk over loopback TCP on 127.0.0.1:
//! - `s05_file_peer recv --dir DIR --files N`: listens on an ephemeral
//!   port, prints `PORT=<n>`, then receives `N` files, one per
//!   connection, each into `DIR` via `FileReceiver` (temp file +
//!   atomic rename). Prints one `RECEIVED ...` line per finished file.
//! - `s05_file_peer send --addr 127.0.0.1:PORT --file PATH --name NAME`:
//!   builds a manifest from `PATH`, sends manifest + chunks + DONE,
//!   prints one `SENT ...` line.
//! - `send ... --cancel-after K`: sends the manifest and `K` chunks,
//!   then a CANCEL frame and exits; the receiver must drop the temp
//!   file and leave no final file.
//!
//! Wire framing is one length-prefixed message per frame
//! (`u32` BE length + payload, validated by
//! `frame::check_frame_prefix` before any allocation — the TH-12
//! rule). Payload kinds: `0x01` manifest (manifest bytes),
//! `0x02` chunk (index `u32` BE, len `u32` BE, data), `0x03` DONE,
//! `0x04` CANCEL. This framing is experiment-local: it is NOT a
//! frozen protocol frame and must not be read as one.

use qfcore_protocol::file_transfer::{
    read_chunk_at, sha256_hex, FileReceiver, FileTransferError, Manifest,
};
use qfcore_protocol::frame::{check_frame_prefix, MAX_ENVELOPE_BYTES};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    assert!(payload.len() <= MAX_ENVELOPE_BYTES);
    stream.write_all(&(payload.len() as u32).to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

fn read_frame(stream: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut prefix = [0u8; 4];
    match stream.read_exact(&mut prefix) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = check_frame_prefix(&prefix).map_err(|r| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame prefix rejected: {}", r.error_code()),
        )
    })?;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    Ok(Some(body))
}

fn run_recv(dir: PathBuf, files: usize) -> Result<(), FileTransferError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    println!("PORT={port}");
    let _ = std::io::stdout().flush();
    for _ in 0..files {
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
        let mut receiver: Option<FileReceiver> = None;
        let mut name = String::new();
        loop {
            let Some(frame) = read_frame(&mut stream)? else {
                break;
            };
            if frame.is_empty() {
                continue;
            }
            match frame[0] {
                0x01 => {
                    let manifest = Manifest::decode(&frame[1..])?;
                    name = manifest.file_name.clone();
                    println!(
                        "MANIFEST transfer={} name={} len={} chunks={} sha256={}",
                        manifest.transfer_id_hex(),
                        manifest.file_name,
                        manifest.file_len,
                        manifest.chunk_count(),
                        sha256_hex(&manifest.file_sha256)
                    );
                    let _ = std::io::stdout().flush();
                    receiver = Some(FileReceiver::new(manifest, &dir)?);
                }
                0x02 => {
                    let Some(recv) = receiver.as_mut() else {
                        println!("RECEIVE_ERROR no manifest before chunk");
                        break;
                    };
                    if frame.len() < 9 {
                        println!("RECEIVE_ERROR short chunk frame");
                        break;
                    }
                    let index = u32::from_be_bytes(frame[1..5].try_into().unwrap());
                    let len = u32::from_be_bytes(frame[5..9].try_into().unwrap()) as usize;
                    if frame.len() != 9 + len {
                        println!("RECEIVE_ERROR chunk frame length mismatch");
                        break;
                    }
                    match recv.write_chunk(index, &frame[9..]) {
                        Ok(newly) => println!(
                            "CHUNK index={index} newly={newly} confirmed={}/{}",
                            recv.confirmed().confirmed_count(),
                            recv.manifest().chunk_count()
                        ),
                        Err(e) => println!("CHUNK_REJECTED index={index} error={e}"),
                    }
                    let _ = std::io::stdout().flush();
                }
                0x03 => {
                    let Some(recv) = receiver.as_mut() else {
                        println!("RECEIVE_ERROR no manifest before done");
                        break;
                    };
                    match recv.finish() {
                        Ok(digest) => {
                            println!(
                                "RECEIVED name={} sha256={} file_sha256={} chunks={} confirmed={}",
                                recv.manifest().file_name,
                                sha256_hex(&digest),
                                sha256_hex(&recv.manifest().file_sha256),
                                recv.manifest().chunk_count(),
                                recv.confirmed().confirmed_count()
                            );
                            println!("DONE name={}", recv.manifest().file_name);
                        }
                        Err(e) => println!("RECEIVE_ERROR name={name} error={e}"),
                    }
                    let _ = std::io::stdout().flush();
                    break;
                }
                0x04 => {
                    if let Some(recv) = receiver.as_mut() {
                        let temp = recv.temp_path().to_path_buf();
                        let final_path = recv.final_path().to_path_buf();
                        recv.cancel();
                        println!(
                            "CANCELLED name={name} temp_gone={} final_exists={}",
                            !temp.exists(),
                            final_path.exists()
                        );
                    } else {
                        println!("CANCELLED name={name} temp_gone=true final_exists=false");
                    }
                    let _ = std::io::stdout().flush();
                    break;
                }
                other => {
                    println!("RECEIVE_ERROR unknown frame kind {other}");
                    break;
                }
            }
        }
        // Dropping an unfinished receiver removes its temp file; a
        // finished one has already renamed it away.
        if let Some(recv) = &receiver {
            if !recv.is_finished() && !recv.is_cancelled() {
                println!(
                    "DISCONNECTED name={name} temp_gone={} final_exists={}",
                    !recv.temp_path().exists(),
                    recv.final_path().exists()
                );
            }
        }
        drop(receiver);
        let _ = std::io::stdout().flush();
    }
    println!("RECV_DONE count={files}");
    Ok(())
}

fn run_send(
    addr: &str,
    file_path: PathBuf,
    name: &str,
    cancel_after: Option<u32>,
) -> Result<(), FileTransferError> {
    let manifest = Manifest::from_file(&file_path, name)?;
    let mut file = File::open(&file_path)?;
    let mut stream = TcpStream::connect(addr)?;
    let mut payload = vec![0x01u8];
    payload.extend_from_slice(&manifest.encode());
    write_frame(&mut stream, &payload)?;
    let total = manifest.chunk_count();
    let to_send = match cancel_after {
        Some(k) => k.min(total),
        None => total,
    };
    for index in 0..to_send {
        let data = read_chunk_at(&mut file, manifest.file_len, index)?;
        let mut payload = vec![0x02u8];
        payload.extend_from_slice(&index.to_be_bytes());
        payload.extend_from_slice(&(data.len() as u32).to_be_bytes());
        payload.extend_from_slice(&data);
        write_frame(&mut stream, &payload)?;
    }
    if cancel_after.is_some() {
        write_frame(&mut stream, &[0x04u8])?;
        println!(
            "SENT_CANCEL name={name} after={to_send} of {total} sha256={}",
            sha256_hex(&manifest.file_sha256)
        );
        return Ok(());
    }
    write_frame(&mut stream, &[0x03u8])?;
    println!(
        "SENT name={name} sha256={} chunks={total}",
        sha256_hex(&manifest.file_sha256)
    );
    Ok(())
}

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("recv") => {
            let dir = arg_value(&args, "--dir")
                .map(PathBuf::from)
                .unwrap_or_default();
            let files = arg_value(&args, "--files")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            run_recv(dir, files)
        }
        Some("send") => {
            let addr = arg_value(&args, "--addr").unwrap_or_default();
            let file_path = arg_value(&args, "--file")
                .map(PathBuf::from)
                .unwrap_or_default();
            let name = arg_value(&args, "--name").unwrap_or_default();
            let cancel_after = arg_value(&args, "--cancel-after").and_then(|v| v.parse().ok());
            run_send(&addr, file_path, &name, cancel_after)
        }
        _ => {
            eprintln!("usage: s05_file_peer recv --dir DIR --files N | send --addr ADDR --file PATH --name NAME [--cancel-after K]");
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("s05_file_peer error: {e}");
        std::process::exit(1);
    }
}
