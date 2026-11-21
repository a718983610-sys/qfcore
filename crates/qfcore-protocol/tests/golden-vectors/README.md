# Golden vectors for ADR-003 §2.10.6

Deterministic, pure-stdlib Python scripts that generate and cross-check the
golden byte vectors published in `docs/adr/003-serialization.md` §2.10.6
(BASE Envelope / Handshake / Authorization / Control plus V-01–V-13).
No Rust code, no network, no real machine: the scripts only construct
Protobuf wire bytes by hand and decode them with an independent hand-written
wire-format reader.

## Files

- `build_vectors.py` — builds the four BASE messages and vectors V-01–V-13
  from fixed deterministic material, then independently decodes every vector
  and asserts the intended fields are present (including V-13: outer length
  prefix 104, Envelope parses completely, inner payload is exactly V-02 and
  ends with unknown field 99).
- `verify_doc_hex.py` — extracts every long hex literal from §2.10.6 and
  checks that each computed vector appears in the document byte-identical,
  and that each documented hex decodes as well-formed wire bytes (V-13 is
  decoded layer by layer: length prefix → Envelope → inner Handshake).

## Run

From this directory:

```sh
python3 build_vectors.py     # expect: ALL CHECKS PASSED
python3 verify_doc_hex.py    # expect: DOC HEX VERIFICATION PASSED (17 items)
```

Both scripts resolve the document path relative to the repository root
(script directory `parents[3]`), so they work from any checkout path, any
machine, and any invoking user.

## Output meaning

- `build_vectors.py` prints one line per vector (`<name> (<n> B): <hex>`)
  followed by `ALL CHECKS PASSED`. Any assertion failure means the
  construction itself is wrong — fix the script, never the document.
- `verify_doc_hex.py` prints `found <n> long hex literals`, one `OK <name>`
  line per vector (4 BASE + V-01–V-13 = 17 lines), then
  `DOC HEX VERIFICATION PASSED`. A missing vector means the document and the
  computed vectors disagree — investigate whether the script or the document
  is wrong; do not edit the document to make the script pass, and do not
  edit the script to match wrong data.

## Relation to G2

These vectors are **DESIGN / NOT_EXECUTED** golden samples: they prove the
published hex is well-formed and self-consistent. G2 (2026-12-03 check)
executes the same vectors against the real parser built from the real
`.proto` and asserts the expected rejection codes, rejection layers, and
the "no authorization performed" conditions. Passing here is not a G2 pass.
