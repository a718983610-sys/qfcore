# Transparent relay — design and staged migration

Status: stages 1-3 landed. Stage 3 wires endpoint key exchange
into session setup and seals the data plane; the mode is still
opt-in on all three ends and the default is unchanged. The
terminating relay remains the default and is a **development
candidate only**; nothing here retroactively describes it as
end-to-end encrypted, and the frozen contract
(`TRANSPORT-RELAY-CONTRACT-v1.md`) is not amended by this document.

## Why

The terminating relay holds one session to each endpoint and
forwards plaintext QFCT payloads: the server can read desktop
frames, input and file chunks, and can modify them undetectably.
The formal contract requires a transparent relay: the server
forwards ciphertext only.

## Design

- Endpoints (controller, agent) each generate an ephemeral X25519
  keypair per session. Public keys are exchanged through the
  server during session setup; the server learns nothing usable
  from them. Private keys never leave the endpoints.
- Per channel, per direction keys: HKDF-SHA256, salt = session
  id, info = `qfcore-transparent-relay/v1/<channel>/<direction>`,
  over the X25519 shared secret.
- Envelope `QFTE` v1 per relayed message:
  `magic "QFTE" | version u8 | channel u8 | seq u64 BE |
  ChaCha20-Poly1305 ciphertext+tag`. Header is AEAD additional
  data; nonce is the sequence number (unique per key). Receivers
  keep a 128-sequence replay window and reject replays and
  out-of-window sequences before AEAD work.
- Server in `RelayMode::Transparent`: validates only the header
  shape (`relay_accepts`), forwards payload bytes verbatim, drops
  anything that is not a well-formed envelope for that channel.
  QoS token bucket, backpressure, teardown and revocation
  behaviour are unchanged. Control channel stays server-terminated
  (matchmaking, lease, revocation are server functions); only
  desktop/input/file payloads become opaque.

## Stages

1. Design (this document). ✅
2. Envelope + endpoint seal/open + server gate + `RelayMode`
   switch, default unchanged, tests prove: roundtrip both
   directions, tamper/wrong-channel/replay/wrong-session
   rejection, relay forwards ciphertext byte-identically and
   drops plaintext. ✅ (this change)
3. Wire ephemeral public-key exchange into session setup
   (controller/agent crates), seal/open at the endpoints, then
   flip the default to `Transparent` only when the full suite —
   including QUIC e2e and fault injection — passes in that mode.
   ✅ wiring landed (this change), default NOT flipped:
   - Key exchange rides the control channel under session tag
     101 (`TAG_RELAY_KEY_FRAME`); the server forwards frames
     verbatim inside an active session, like handshake frames.
   - Four steps: controller OFFER (ephemeral X25519 public key)
     -> agent ACCEPT (its ephemeral key + device-key ECDSA
     signature over the transcript: session id, generation, both
     public keys) -> controller CONFIRM (device signature already
     verified; CONFIRM carries an HMAC-SHA256 under a key derived
     from the X25519 shared secret, label `CONFIRM`, so the relay
     cannot forge it) -> agent ACK (HMAC under label `ACK`).
     An unauthenticated CONFIRM is refused and the agent sends
     REJECT. Data flows only after a verified ACK, so neither
     side sends plaintext into a sealed channel or ciphertext
     into an unsealed one. A few pre-seal desktop frames may be
     dropped; a reliable-channel plaintext, plaintext after an
     envelope, or a desktop plaintext flood stops the relay and
     the session closes with reason `relay_mode_mismatch` (not a
     silent black hole). An agent that is not in transparent mode
     answers OFFER with REJECT (`mode mismatch`) so the controller
     fails immediately instead of waiting out the exchange
     timeout. The controller requests a fresh keyframe after ACK
     to restart the desktop stream from a base.
   - Binding: substituting either ephemeral key breaks the
     device signature or the transcript echo; the agent accepts
     a controller key only inside a session whose credential
     handshake it already verified (account/device/session/
     generation/capabilities), and only for the exact
     session+generation. Wrong-session/stale-generation/
     duplicate/malformed frames are dropped; the controller
     fails the session closed on timeout or mismatch — no
     plaintext fallback when the mode was requested.
   - Seal/open lives in the session layer
     (`qfcore-session::transparent`, moved from the server crate
     so all three ends share it): desktop/input/file payloads
     seal on send and open on receive; control is never sealed.
     Envelope overhead is reserved inside the channel cap.
     Unopenable desktop envelopes are dropped like lost frames
     (keyframe recovery heals); on reliable input/file they are
     terminal protocol violations. Ciphers are per
     session+generation and cleared on session end, transport
     loss and before pooled channels serve another session;
     recovery re-runs the exchange with fresh keys.
   - Opt-in switches: `ServerConfig.relay_mode`,
     `AgentConfig.transparent_relay`,
     `Controller::set_transparent_relay`, wired to CLI and
     product config: `--transparent-relay` on all three binaries
     (server/agent/controller), plus `transparent_relay` product
     config key / `QFCORE_TRANSPARENT_RELAY` env for agent and
     controller (`ProductClient` applies it before opening
     sessions). Default remains terminating everywhere. Mismatch fails closed:
     a non-sealing agent answers the key offer with REJECT, and
     plaintext that is not a bounded pre-seal desktop burst stops
     the relay (`relay_mode_mismatch` on SESSION_CLOSED). Sealing
     endpoints + terminating server = envelopes forwarded unopened
     (still end-to-end sealed, server just does not enforce it).
   - Evidence: identical `exercise_flow` e2e assertions green
     in transparent mode over in-memory transport; QUIC variant
     added (ignored locally where UDP is blocked, runs in CI).
     Default flip remains a later stage.
4. Remove or quarantine the terminating path behind an explicit
   development flag; formal ruling/contract alignment. ⏳

## Honest limits

- Metadata (timing, sizes, channel, session existence) remains
  visible to the server; this design protects payload content
  and integrity, not traffic analysis.
- Binding residual trust: the registered device public key the
  controller verifies against comes from the server registry
  (existing trust model). A server that registers its own
  device, or a compromised device key, is out of scope; account
  identity on the controller side is still only as strong as
  the account-auth story (P0-01). Transparent mode must not be
  claimed as production end-to-end security until the formal
  identity/authority qualification lands.
- Fault injection was re-run in transparent mode (soak2 suite:
  lease expiry, revocation, concurrent abnormal close, file
  upload interruption); multi-hour wall-clock soak has not run
  in either mode.
- Desktop lossy channel: dropped envelopes create sequence gaps;
  the replay window tolerates gaps, and frame-gap/keyframe
  recovery already handles loss above this layer.

## Default-switch decision (2026-12-15)

Decision: the default stays terminating until real-machine
acceptance passes. Opt-in (`--transparent-relay` /
`transparent_relay` config) is the only way to seal today; no
silent flip, no plaintext fallback when sealing was requested.

The default may flip to `Transparent` only when every gate
below is evidenced (not merely implemented):

1. Real-machine acceptance on the target Windows host:
   transparent session end-to-end (desktop/input/file/
   clipboard/audio), recovery re-exchange, revocation and
   lease-expiry teardown, service install/upgrade/rollback/
   uninstall, privacy-lock physical blanking confirmed.
2. QUIC transparent e2e green in CI on Linux and Windows
   (not only in-memory transport).
3. Fault-injection + soak suites green in transparent mode at
   amplified scale, plus one multi-hour wall-clock soak with
   resource baselines returning to zero.
4. Formal identity/authority qualification (P0-01): account
   session binding so the device key the controller verifies
   against is not solely server-registry trust.
5. Production TLS with a real CA and certificate issuance
   wired into the binaries (no test TLS on the data path).
6. Formal contract alignment: transparent relay written into
   the frozen contract by a formal decision, not by this doc.
7. Mixed-version behaviour proven: old terminating-only peers
   get an explicit REJECT/`relay_mode_mismatch`, never a
   silent black hole or plaintext downgrade.
8. Rollback switch rehearsed: flipping back to terminating
   by config alone, with in-flight sessions failing closed.

Until then, claiming end-to-end encryption by default is
prohibited; the terminating default is a development candidate.

Evidence collected against these eight gates, including items
that were not run, is recorded in
`docs/RELAY-SWITCH-GATE-EVIDENCE-20261215.md`. That record does
not change the gates above and does not flip the default.
