# Global Resource Budget (P1-01)

Single source of truth: `qfcore_protocol::budget`. Every capacity
below is a constant there; other crates alias it, never restate the
literal. Changing a budget line means changing one constant and
this table together (consistency tests pin the values).

## Per-process budget lines

| Category | Line | Value | Over-budget behaviour |
|---|---|---|---|
| Queues | Lifecycle-event queue / session | 128 items | Drop incoming / evict non-critical first |
| Queues | Control/input/file channel queues | 64 items | Throttle sender (backpressure) |
| Queues | Desktop sender queue | 8 items | Drop oldest, keep newest |
| Queues | Agent control inbox | 64 items | Throttle |
| Queues | Agent handshake inbox | 16 items | Refuse new handshake |
| Queues | Agent pending pre-auth requests | 64 items, 10 s | Refuse new (UNAUTHORIZED on expiry) |
| Queues | Server incoming channels / connection | 16 items | Refuse new channel |
| Queues | Controller pending frames | 8 items | Drop oldest |
| Connections | Server concurrent connections | 1,024 permits | Refuse new connection |
| Media | Raw desktop frame | 64 MiB | Refuse frame, request keyframe |
| Media | Encoded desktop frame | 72 MiB | Drop frame, request keyframe |
| Media | Desktop chunk payload | 512 KiB | Reject chunk |
| Media | Session media worst case | queue×chunk + encoded (≈76 MiB) | as above |
| Clipboard | Text, each direction | 256 KiB | Refuse (FRAME_TOO_LARGE) |
| Audio | One frame / jitter buffer | 64 KiB / 25 frames | Drop oldest |
| Files | Concurrent transfers / agent | 64 | Refuse new transfer |
| Files | Transfer-id tombstones | 1,024 | Drop oldest tombstone |
| Files | Upload window | 32 chunks | Throttle |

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
