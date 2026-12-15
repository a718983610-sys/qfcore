# Diagnostics & Observability (P1-13)

Shared implementation: `qfcore_protocol::diag`.

## Structured log field spec
One JSON object per line: `ts_ms`, `event`, optional `session_id`
(hex), `device_id`, `generation`, `error_code` (registry:
ERROR-CODE-MAPPING.md), `detail` (redacted free text). Server
verbose logs render through `LogEvent`; secret-shaped
`key=value` fragments in detail are replaced with `[REDACTED]`.

## Metrics
`Metrics` counters (atomics): `connections_total`,
`sessions_opened`, `sessions_closed`, `queue_dropped`,
`rejections_by_code`. Server counts connections, session
open/close, and open/recovery rejections by error code. Queue
drop counts remain in `qfcore-session` channel stats and can be
folded in via `add_queue_dropped`.

## Health snapshot
`ServerHandle::health_snapshot()` / `Agent::health_snapshot()`:
component, version, uptime_ms, devices online/total,
sessions_active, metrics. Renders as JSON.

## Diagnostic bundle
`diagnostic_bundle()` on server/agent: health + caller fields.
Secret-shaped keys (secret/token/password/private/credential/
key/content/clipboard/payload) are dropped entirely; remaining
values are redacted. Bundles never contain keys, tokens, or
file/clipboard content.

## Redaction coverage (2026-12-15 takeover)
`redact_text` covers `key=value`, `key: value`, JSON
`"key":"value"`, `Bearer <token>`, URL query secrets, and bare
credential-shaped blobs (>=32 chars). Secret-key markers also
include seed/authorization/cookie/bearer/signature/pin.
Heuristic: over-redaction is acceptable, leakage is not.
