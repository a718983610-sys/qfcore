# Global Resource Budget (P1-01)

Single source of truth: `qfcore_protocol::budget`. Every capacity
below is a constant there; other crates alias it, never restate the
literal. Changing a budget line means changing one constant and
this table together (consistency tests pin the values).

## Per-process budget lines

| Category | Line | Value | Over-budget behaviour |
|---|---|---|---|
| Queues | Lifecycle-event queue / session | 128 items | Drop incoming / evict non-critical first |
| Queues | Control/input/file channel queues | 64 items + byte caps below | Throttle sender (backpressure) |
| Queues | Desktop sender queue | 8 items + 8 MiB bytes | Drop oldest, keep newest |
| Queues | Sender-queue byte caps (C-03) | control 256 KiB / input 256 KiB / desktop 8 MiB / file 2 MiB; one max item admitted into an empty queue | Throttle / drop oldest |
| Queues | Per-session sender-queue worst case | 11.25 MiB | as above |
| Queues | Agent control inbox | 64 items | Throttle |
| Queues | Agent handshake inbox | 16 items | Refuse new handshake |
| Queues | Agent pending pre-auth requests | 64 items, 10 s | Refuse new (UNAUTHORIZED on expiry) |
| Queues | Server incoming channels / connection | 16 items | Refuse new channel |
| Queues | Controller pending frames | 8 items + 64 MiB bytes | Drop oldest |
| Media | Controller retained media, all displays (C-04) | baselines 160 MiB + partials 96 MiB + pending 64 MiB = 320 MiB (was >2.6 GiB at 16 displays) | Evict other display / drop oldest, re-keyframe |
| Connections | Server concurrent connections | 64 permits (permit held from handshake start, C-02) | Refuse new connection |
| Connections | QUIC per connection (C-01) | 4 bidi streams, 0 uni, no datagrams; stream window 1 MiB, receive 2 MiB, send 2 MiB | Flow-control block |
| Connections | Server connection-driven worst case | 64 x (11.25 MiB queues + 4 MiB QUIC) ≈ 976 MiB (was ~139 GiB) | Refuse new connection |
| Media | Raw desktop frame | 64 MiB | Refuse frame, request keyframe |
| Media | Encoded desktop frame | 72 MiB | Drop frame, request keyframe |
| Media | Desktop chunk payload | 512 KiB | Reject chunk |
| Media | Session media worst case | desktop queue byte cap 8 MiB + one encoded frame 72 MiB = 80 MiB | as above |
| Clipboard | Text, each direction | 256 KiB | Refuse (FRAME_TOO_LARGE) |
| Clipboard | PNG image, each direction | 768 KiB | Refuse (FRAME_TOO_LARGE) |
| Clipboard | File list encoded / entries / path | 256 KiB / 256 / 4 KiB | Refuse (FRAME_TOO_LARGE) |
| Audio | One frame / jitter buffer | 64 KiB / 25 frames default, capacity clamped to 250 frames max (C2-3) | Drop oldest / clamp |
| Files | Concurrent transfers / agent | 64 | Refuse new transfer |
| Files | Transfer-id tombstones | 1,024 | Drop oldest tombstone |
| Files | Upload window | 32 chunks | Throttle |
| Connections | Per-IP concurrent connections (C-06) | 8 of 64 permits | Refuse new connection |
| Connections | Registration failure limits (C-06, Q-1) | device+source 5/10 min → cool 15 min; per-IP 20/10 min → cool 10 min | Refuse before challenge |
| Queues | Controller displays-changed generations (C-07) | 8 | Drop oldest |
| Registry | Registered devices (C-08) | 100,000, never evicted (key binding) | Refuse new device |
| Registry | Closed-session tombstones (C-08) | 4,096 FIFO | Drop oldest |
| Queues | Controller receipts / pending input (C-08) | 4,096 each | Drop oldest / refuse new input |
| Files | Directory listing (C-11) | 2,048 entries + 512 KiB name bytes | Refuse (explicit error) |
| Files | Aggregate in-flight declared transfer bytes (C-10) | 64 GiB across all concurrent transfers | Refuse new transfer |
| Bandwidth | Global relay aggregate (C-13) | 100 MB/s default across all sessions (0 = operator opt-out) | Throttle |
| Bandwidth | QoS accounting (C-13) | payload + 16 B wire overhead per message | Throttle |
| Media | H.264 encoder stdout buffer (C1-2) | 72 MiB hard cap (= encoded frame ceiling) | Fail encode, kill ffmpeg |
| Media | H.264 bitrate retune (C1-5) | ±10% deadband + 2 s minimum restart interval | Hold newest target as pending until due |
| Audio | MemorySink retained PCM (C2-3) | 16 MiB | Refuse write whole, counted |

Message-size ceilings (1 MiB envelope, 64 KiB control payload) live
in `qfcore_protocol::contract`/`frame` and bound every queue item
above; queue memory worst case = capacity × item ceiling.

## Unbounded-channel audit

`grep unbounded_channel|UnboundedSender|UnboundedReceiver` over
`crates/`: **0 hits**. All `mpsc` channels are created with a
budget capacity above. Exemptions, by construction bounded:
`watch` channels hold exactly one value; `oneshot` holds one
reply. Collections with caps: single-use registry, rate-limit
buckets (idle eviction), receipts/pending-input maps in the
controller (4,096 each), cleanup ledger (one entry per resource
kind). No other grow-forever collection is permitted; new ones
must add a budget line here first.

## Observability

`budget::BudgetCounters` counts refused-new / dropped-oldest /
dropped-incoming / throttled events per component; channel stats
(`dropped_oldest`, event evictions) feed the same categories.
Budget pressure must be visible in diagnostics, never silent.
Wired (C-09): the server records refused-new for connection
permits, per-IP share and registration cooling, exposed via
`ServerHandle::budget_counters()`; per-IP live charge via
`ServerHandle::ip_connection_count()`.

## Persistence and long-run notes (C-12/C-14/C-15)

State persistence snapshots under the state lock but writes +
fsyncs outside it, serialized by a persist gate with sequence
coalescing (a stale snapshot never overwrites a newer one;
bursts collapse to the latest write). Full-state rewrite per
registration/revocation remains by design at this scale
(≤100k device records); incremental journaling is future work
if registry size or churn grows.

Long-run collections audit (C-14): per-IP counts are RAII and
removed at zero; rate-limit buckets prune idle and cap;
tombstones/receipts/pending-input/displays-changed are FIFO
capped above; revoked device/account sets grow only by
operator action and are never evicted (eviction would silently
un-revoke) — that growth is intentional and operator-bounded.
Device records are capped and never evicted (key binding).
Soak evidence (C-15), as of 2026-12-15 (detail and exact
commands in `docs/SOAK-AUDIT.md`): `soak.rs` session +
abandoned-connection cycles assert baseline return (sessions,
devices, per-IP charge); unit floods cover displays-changed
(10k) and per-IP guard churn (10k). `soak2.rs` adds mixed
open/abandon/recover cycles, an abandon flood, and concurrent
vanish/recover — in both terminating and transparent relay
modes — at CI scale (12 cycles / 300 abandoned / 4 devices x
2 rounds) and at amplified scale (48 / 1200 / 16 x 8, 10
passed, ~200 s test body; iteration amplification, not
wall-clock). Wall-clock: `wallclock.rs` ran 30 minutes
(1800 s, 305 churn rounds, fd 10->10, RSS 14928->18252 KiB,
baseline assertions green) and `wallclock_quic.rs` ran
30 minutes over real QUIC, and `wallclock_transparent.rs`
ran 30 minutes in transparent relay mode (QFR-A04; detail
in `docs/SOAK-AUDIT.md`). Still open, not claimed: a
multi-hour (>30 min) wall-clock soak remains an operator run
(`QFCORE_WALLCLOCK_SECS` amplification, e.g. 14400 = 4 h);
the 30-minute runs do not substitute for it.
