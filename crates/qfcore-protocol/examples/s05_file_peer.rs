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
//! `0x04` CANCEL, `0x05` manifest header (Sprint 06 P0-4 paged
//! mode), `0x06` manifest page (paged mode), `0x07` batched
//! `ChunkAck` (receiver -> sender, paged mode only). This framing is
//! experiment-local: it is NOT a frozen protocol frame and must not
//! be read as one.
//!
//! Paged mode (`send --paged`): the sender transmits the manifest
//! header (`0x05`) followed by the manifest pages (`0x06`) in
//! reverse page order — the receiver must reassemble out-of-order
//! pages via `ManifestAssembler` — then the chunks as usual. The
//! receiver sends one batched ack (`0x07`) per 64 newly confirmed
//! chunks and flushes the remainder at DONE; the sender drains those
//! batches after DONE and prints `ACK_BATCHES`. In non-paged mode
//! the receiver sends no acks, exactly as in Sprint 05.

use qfcore_protocol::file_transfer::{
    read_chunk_at, sha256_hex, FileReceiver, FileTransferError, Manifest, ManifestAssembler,
    ManifestHeader, ManifestPage,
};
use qfcore_protocol::frame::{check_frame_prefix, MAX_ENVELOPE_BYTES};
use qfcore_protocol::resume::{ChunkAckAccumulator, ChunkAckBatch, CHUNK_ACK_BATCH_SIZE};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};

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

fn transfer_id_hex(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// Finish a paged manifest assembler once it holds every page:
/// prints `MANIFEST_PAGED` and builds the `FileReceiver`.
/// Returns `Ok(None)` while pages are still missing.
fn try_finish_assembler(
    assembler: &mut Option<ManifestAssembler>,
    dir: &Path,
) -> Result<Option<FileReceiver>, FileTransferError> {
    let Some(inner) = assembler.as_mut() else {
        return Ok(None);
    };
    if !inner.is_complete() {
        return Ok(None);
    }
    let pages = inner.page_count();
    let owned = assembler.take().unwrap();
    let manifest = owned.finish()?;
    println!(
        "MANIFEST_PAGED transfer={} name={} len={} chunks={} pages={}",
        transfer_id_hex(&manifest.transfer_id),
        manifest.file_name,
        manifest.file_len,
        manifest.chunk_count(),
        pages
    );
    let _ = std::io::stdout().flush();
    Ok(Some(FileReceiver::new(manifest, dir)?))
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
        let mut assembler: Option<ManifestAssembler> = None;
        let mut paged = false;
        let mut ack_acc = ChunkAckAccumulator::new();
        let mut ack_batches_sent: u64 = 0;
        let mut ack_total: u64 = 0;
        let mut name = String::new();
        while let Some(frame) = read_frame(&mut stream)? {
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
                0x05 => {
                    let header = ManifestHeader::decode(&frame[1..])?;
                    name = header.file_name.clone();
                    println!(
                        "MANIFEST_HEADER transfer={} name={} len={} chunks={} pages={} sha256={}",
                        transfer_id_hex(&header.transfer_id),
                        header.file_name,
                        header.file_len,
                        header.chunk_count,
                        ManifestPage::page_count_for(header.chunk_count),
                        sha256_hex(&header.file_sha256)
                    );
                    let _ = std::io::stdout().flush();
                    paged = true;
                    assembler = Some(ManifestAssembler::new(header));
                    if let Some(recv) = try_finish_assembler(&mut assembler, &dir)? {
                        receiver = Some(recv);
                    }
                }
                0x06 => {
                    let Some(asm) = assembler.as_mut() else {
                        println!("RECEIVE_ERROR page before header");
                        break;
                    };
                    let page = ManifestPage::decode(&frame[1..])?;
                    let page_index = page.page_index;
                    let complete = asm.add_page(page)?;
                    println!(
                        "MANIFEST_PAGE page={page_index} complete={complete} received={}/{}",
                        asm.received_page_count(),
                        asm.page_count()
                    );
                    let _ = std::io::stdout().flush();
                    if let Some(recv) = try_finish_assembler(&mut assembler, &dir)? {
                        receiver = Some(recv);
                    }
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
                        Ok(newly) => {
                            println!(
                                "CHUNK index={index} newly={newly} confirmed={}/{}",
                                recv.confirmed().confirmed_count(),
                                recv.manifest().chunk_count()
                            );
                            // Paged mode only: batched acks back to
                            // the sender, one batch per 64 chunks.
                            if paged && newly {
                                if let Some(batch) = ack_acc.push(index) {
                                    let mut payload = vec![0x07u8];
                                    payload.extend_from_slice(&batch.encode());
                                    write_frame(&mut stream, &payload)?;
                                    ack_batches_sent += 1;
                                    ack_total += batch.len() as u64;
                                }
                            }
                        }
                        Err(e) => println!("CHUNK_REJECTED index={index} error={e}"),
                    }
                    let _ = std::io::stdout().flush();
                }
                0x03 => {
                    let Some(recv) = receiver.as_mut() else {
                        println!("RECEIVE_ERROR no manifest before done");
                        break;
                    };
                    // Paged mode only: flush the remaining batched
                    // acks before finishing, so the sender learns
                    // every confirmation.
                    if paged {
                        if let Some(batch) = ack_acc.flush() {
                            let mut payload = vec![0x07u8];
                            payload.extend_from_slice(&batch.encode());
                            write_frame(&mut stream, &payload)?;
                            ack_batches_sent += 1;
                            ack_total += batch.len() as u64;
                        }
                    }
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
                            if paged {
                                println!(
                                    "ACK_BATCHES sent={ack_batches_sent} total_acked={ack_total}"
                                );
                            }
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
    paged: bool,
) -> Result<(), FileTransferError> {
    let manifest = Manifest::from_file(&file_path, name)?;
    let mut file = File::open(&file_path)?;
    let mut stream = TcpStream::connect(addr)?;
    if paged {
        // Paged mode (Sprint 06 P0-4): header first, then pages in
        // reverse order so the receiver must reassemble out-of-order
        // pages; chunks follow exactly as in non-paged mode.
        let header = manifest.header();
        let mut payload = vec![0x05u8];
        payload.extend_from_slice(&header.encode());
        write_frame(&mut stream, &payload)?;
        for page in manifest.pages().into_iter().rev() {
            let mut payload = vec![0x06u8];
            payload.extend_from_slice(&page.encode());
            write_frame(&mut stream, &payload)?;
        }
        println!(
            "SENT_PAGED name={name} pages={} chunks={}",
            manifest.page_count(),
            manifest.chunk_count()
        );
        let _ = std::io::stdout().flush();
    } else {
        let mut payload = vec![0x01u8];
        payload.extend_from_slice(&manifest.encode());
        write_frame(&mut stream, &payload)?;
    }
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
    if paged {
        // Drain the batched acks the receiver sent back: one batch
        // per 64 chunks, plus a flush of the remainder at DONE.
        let expected_batches = (total as usize).div_ceil(CHUNK_ACK_BATCH_SIZE) as u64;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(15)))?;
        let mut batches: u64 = 0;
        let mut acked: u64 = 0;
        while batches < expected_batches {
            match read_frame(&mut stream) {
                Ok(Some(frame)) if !frame.is_empty() && frame[0] == 0x07 => {
                    let batch = ChunkAckBatch::decode(&frame[1..]).map_err(|e| {
                        FileTransferError::InvalidManifest(format!(
                            "ack batch decode failed: {e:?}"
                        ))
                    })?;
                    acked += batch.len() as u64;
                    batches += 1;
                }
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) => break,
            }
        }
        println!("ACK_BATCHES received={batches} total_acked={acked}");
        let _ = std::io::stdout().flush();
    }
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
            let paged = args.iter().any(|a| a == "--paged");
            run_send(&addr, file_path, &name, cancel_after, paged)
        }
        _ => {
            eprintln!("usage: s05_file_peer recv --dir DIR --files N | send --addr ADDR --file PATH --name NAME [--cancel-after K] [--paged]");
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("s05_file_peer error: {e}");
        std::process::exit(1);
    }
}
