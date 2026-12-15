# Optimization audit (opt2, 2026-12-15)

Scope: panic paths, unhandled errors, unsafe FFI, dependencies,
dead code. Baseline b5c6869.

## Findings and actions

1. **Lock poisoning cascade (fixed).** ~150 production sites used
   `.lock().expect(...)` / `.lock().unwrap()`. One panic while a
   lock is held poisons it; every later acquisition then panics,
   turning a single fault into a full outage. Added
   `qfcore_protocol::sync::{MutexExt,RwLockExt}` poison-recovering
   acquisition and swept all production sites (server, session,
   agent, controller, protocol). Guarded values are plain data
   whose invariants are re-checked at use sites (authorization,
   generation, bounded queues), so recovery is safer than cascade.
   Regression tests poison both lock kinds and recover.

2. **Panic paths from untrusted input (audited, no change).**
   Remaining production `unwrap`/`expect`/`unreachable!` are
   length-checked slice conversions (`wire[0..4]` after a length
   guard), literal address parses, or checked-above invariants.
   Frame/clipboard/file decoders validate lengths before indexing
   (spot-checked agent/controller handshake channels, bitmap
   decode, clipboard file list).

3. **Unsafe FFI (audited).** Unsafe is confined to Windows FFI
   (DXGI/SendInput/clipboard/WASAPI/DPAPI), `BCryptGenRandom`,
   and handle-info queries. DPAPI seal/unseal: null-checked,
   copied out, zeroed (unseal), freed exactly once — SAFETY
   comments added. Module-level unsafe rationale added to
   `windows.rs` and `wasapi_render.rs`. No unsound pattern found;
   Windows paths remain native-unverified as registered.

4. **Dependencies (updated).** `cargo update` patch-level bumps
   (tokio, serde, sha2, socket2, zerocopy, tracing, etc.); three
   dependencies remain behind latest within semver-incompatible
   bounds, left for a deliberate upgrade. rustls is pinned to
   0.23.46: 0.23.47+ deprecates the ring provider (no
   post-quantum key exchange); migrating to aws-lc-rs is a
   deliberate crypto-provider change, registered here rather
   than smuggled into a patch bump. rcgen 0.14.12 changed its
   default key algorithm from P-256 to P-384, which broke OCSP
   issuer-key parsing; CA/leaf/test key generation now names
   PKCS_ECDSA_P256_SHA256 explicitly instead of relying on the
   library default.

5. **Dead code (audited, no change).** `clippy -D warnings`
   already gates dead code; remaining `allow(dead_code)` are
   cfg-platform shims, test helpers, and two audit-retained
   server fields with stated reasons.
