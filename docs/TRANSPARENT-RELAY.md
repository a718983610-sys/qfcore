# Transparent relay — design and staged migration

Status: stage 1 (design) + stage 2 (envelope, endpoint seal/open,
server gate, switchable mode) landed in `qfcore-server`. The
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
   ⏳ not in this change; flipping earlier would break every
   existing endpoint, which still sends plaintext.
4. Remove or quarantine the terminating path behind an explicit
   development flag; formal ruling/contract alignment. ⏳

## Honest limits

- Metadata (timing, sizes, channel, session existence) remains
  visible to the server; this design protects payload content
  and integrity, not traffic analysis.
- Public-key exchange via the server is only as trustworthy as
  the session authorization binding it: stage 3 must bind the
  ephemeral keys to the verified authorization snapshot / device
  proof, or a malicious server could substitute keys (MITM).
  Until that binding exists, transparent mode must not be
  claimed as production end-to-end security.
- Desktop lossy channel: dropped envelopes create sequence gaps;
  the replay window tolerates gaps, and frame-gap/keyframe
  recovery already handles loss above this layer.
