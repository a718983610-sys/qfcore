#!/usr/bin/env python3
"""Build QFCore ADR-003 §2.10.6 golden vectors (QFCORE-ADR-014 §四) deterministically.

Pure stdlib. Encodes minimal legal messages, then constructs V-01..V-13 and
independently decodes every vector with a hand-written wire-format reader to
prove the published hex is well-formed Protobuf wire bytes with exactly the
intended fields. Run: python3 build_vectors.py
"""
import sys


def varint(n: int) -> bytes:
    """Unsigned varint; for signed int32 negatives pass the 64-bit two's complement."""
    if n < 0:
        n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def tag(field: int, wire: int) -> bytes:
    return varint((field << 3) | wire)


def f_varint(field: int, value: int) -> bytes:
    return tag(field, 0) + varint(value)


def f_len(field: int, payload: bytes) -> bytes:
    return tag(field, 2) + varint(len(payload)) + payload


def read_varint(buf: bytes, i: int):
    result = 0
    shift = 0
    while True:
        b = buf[i]
        i += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, i
        shift += 7
        assert shift < 70, "varint too long"


def decode_fields(buf: bytes):
    """Return list of (field_no, wire_type, raw_value_bytes_or_int)."""
    fields = []
    i = 0
    while i < len(buf):
        key, i = read_varint(buf, i)
        field, wire = key >> 3, key & 7
        assert field != 0, "field number 0 illegal"
        if wire == 0:
            v, i = read_varint(buf, i)
            fields.append((field, wire, v))
        elif wire == 2:
            ln, i = read_varint(buf, i)
            assert i + ln <= len(buf), f"LEN field {field} overruns buffer"
            fields.append((field, wire, buf[i:i + ln]))
            i += ln
        else:
            raise AssertionError(f"unsupported wire type {wire} at field {field}")
    return fields


def signed32_from_u64(v: int) -> int:
    return v - (1 << 64) if v >= (1 << 63) else v


# ---- fixed deterministic material -------------------------------------------
REQ_ID = bytes(range(0x01, 0x11))        # 16 bytes 01..10
SES_ID = bytes(range(0x11, 0x21))        # 16 bytes 11..20
KID_A = bytes(range(0xA0, 0xC0))         # 32 bytes A0..BF
KID_B = bytes(range(0xC0, 0xE0))         # 32 bytes C0..DF
KEY_ID = bytes(range(0x21, 0x31))        # 16 bytes 21..30
CRED_ID = bytes(range(0x31, 0x41))       # 16 bytes 31..40
CTX_REF = bytes(range(0x41, 0x51))       # 16 bytes 41..50
SIG_PLACEHOLDER = bytes([0x55]) * 64     # structural placeholder, NOT a valid COSE sig

# ---- minimal legal messages ---------------------------------------------------
HANDSHAKE = (
    f_varint(5, 0)            # protocol_major = 0 (explicit)
    + f_varint(6, 1)          # protocol_minor = 1
    + f_varint(8, 1)          # generation = 1
    + f_varint(12, -7)        # device_signature_alg = -7 (ES256)
    + f_len(13, KID_A)        # device_key_id = kid (32 bytes)
)
assert len(HANDSHAKE) == 51, len(HANDSHAKE)

ENVELOPE = (
    f_varint(1, 0)            # protocol_major = 0 (explicit)
    + f_varint(2, 1)          # protocol_minor = 1
    + f_varint(3, 1)          # message_type = 1 HANDSHAKE
    + f_len(4, REQ_ID)
    + f_len(5, SES_ID)
    + f_varint(6, 1)          # generation = 1
    + f_varint(7, 0)          # frame_seq = 0
    + f_varint(8, 0)          # input_seq = 0
    + f_len(9, HANDSHAKE)     # payload = inner Handshake message
)
assert len(ENVELOPE) == 101, len(ENVELOPE)

AUTHORIZATION = (
    f_len(1, b"coord")
    + f_len(2, KEY_ID)
    + f_len(3, b"acct-01")
    + f_len(4, b"dev-01")
    + f_len(5, SES_ID)
    + f_varint(6, 1)
    + f_len(7, bytes([0x01]))  # capabilities packed [VIEW_DESKTOP=1]
    + f_varint(8, 1000)       # issued_at_unix_ms (structural value)
    + f_varint(9, 1000)       # not_before_unix_ms
    + f_varint(10, 2000)      # expires_at_unix_ms
    + f_len(11, CRED_ID)
    + f_len(12, SIG_PLACEHOLDER)
)

CONTROL = (
    f_varint(1, 1)            # input_type = 1 POINTER_MOVE
    + f_varint(2, 1)          # input_seq = 1
    + f_len(3, bytes([0x01, 0x02, 0x03, 0x04]))
    + f_len(4, CTX_REF)
    + f_varint(5, 1)          # generation = 1
)

# ---- vectors ------------------------------------------------------------------
def hs_with_alg(value: int) -> bytes:
    return (
        f_varint(5, 0) + f_varint(6, 1) + f_varint(8, 1)
        + f_varint(12, value) + f_len(13, KID_A)
    )


V = {}
V["V-01"] = ENVELOPE + bytes.fromhex("980601")
V["V-02"] = HANDSHAKE + bytes.fromhex("980601")
V["V-03"] = AUTHORIZATION + bytes.fromhex("980601")
V["V-04"] = CONTROL + bytes.fromhex("980601")
# V-05: capabilities packed [99] instead of [1]
V["V-05"] = AUTHORIZATION.replace(f_len(7, bytes([0x01])), f_len(7, bytes([0x63])))
# V-06: device_signature_alg twice: -7 then 0
V["V-06"] = (
    f_varint(5, 0) + f_varint(6, 1) + f_varint(8, 1)
    + f_varint(12, -7) + f_varint(12, 0) + f_len(13, KID_A)
)
# V-07: device_key_id twice, A then B (A != B)
V["V-07"] = (
    f_varint(5, 0) + f_varint(6, 1) + f_varint(8, 1)
    + f_varint(12, -7) + f_len(13, KID_A) + f_len(13, KID_B)
)
# V-08: protocol_major twice in Envelope (08 00 08 00 + rest)
V["V-08"] = f_varint(1, 0) + f_varint(1, 0) + ENVELOPE[2:]
# V-09: frame length prefix declares 1,048,577 bytes, 0 payload bytes follow
V["V-09"] = (1048577).to_bytes(4, "big")
# V-10: unknown LEN field 99 declares 65535 bytes, only 2 follow
V["V-10"] = bytes.fromhex("9A06FFFF0F") + bytes.fromhex("0000")
# V-11: device_signature_alg = -19
V["V-11"] = hs_with_alg(-19)
# V-12: Envelope without protocol_major (field 1)
V["V-12"] = ENVELOPE[2:]
# V-13: full receive-chain negative vector (FRAME_PREFIX -> ENVELOPE_PARSER
# -> INNER Handshake). 4-byte big-endian length prefix 00000068 (L=104) ||
# 104-byte Envelope whose payload field is `4A 36` wrapping the 54-byte V-02
# inner Handshake. The Envelope differs from the minimal legal Envelope only
# in the payload field (`4A 33` -> `4A 36`).
ENVELOPE_V13 = (
    f_varint(1, 0)            # protocol_major = 0 (explicit)
    + f_varint(2, 1)          # protocol_minor = 1
    + f_varint(3, 1)          # message_type = 1 HANDSHAKE
    + f_len(4, REQ_ID)
    + f_len(5, SES_ID)
    + f_varint(6, 1)          # generation = 1
    + f_varint(7, 0)          # frame_seq = 0
    + f_varint(8, 0)          # input_seq = 0
    + f_len(9, V["V-02"])     # payload = 54-byte V-02 inner Handshake
)
assert len(ENVELOPE_V13) == 104, len(ENVELOPE_V13)
assert ENVELOPE_V13[:48] == ENVELOPE[:48], "V-13 Envelope must differ only in payload"
V["V-13"] = (104).to_bytes(4, "big") + ENVELOPE_V13
assert len(V["V-13"]) == 108, len(V["V-13"])

# ---- independent verification ---------------------------------------------------
env_fields = decode_fields(ENVELOPE)
assert [f[0] for f in env_fields] == [1, 2, 3, 4, 5, 6, 7, 8, 9], env_fields
assert env_fields[8][2] == HANDSHAKE, "payload must equal the Handshake bytes"
hs_fields = decode_fields(HANDSHAKE)
assert [f[0] for f in hs_fields] == [5, 6, 8, 12, 13], hs_fields
assert signed32_from_u64(hs_fields[3][2]) == -7
assert hs_fields[4][2] == KID_A
auth_fields = decode_fields(AUTHORIZATION)
assert [f[0] for f in auth_fields] == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
assert auth_fields[6][2] == bytes([0x01])
ctrl_fields = decode_fields(CONTROL)
assert [f[0] for f in ctrl_fields] == [1, 2, 3, 4, 5]

for name in ("V-01", "V-02", "V-03", "V-04"):
    fs = decode_fields(V[name])
    assert fs[-1] == (99, 0, 1), (name, fs[-1])
fs = decode_fields(V["V-05"])
assert [f for f in fs if f[0] == 7][0][2] == bytes([0x63])
fs = decode_fields(V["V-06"])
algs = [signed32_from_u64(f[2]) for f in fs if f[0] == 12]
assert algs == [-7, 0], algs
fs = decode_fields(V["V-07"])
kids = [f[2] for f in fs if f[0] == 13]
assert kids == [KID_A, KID_B] and KID_A != KID_B
fs = decode_fields(V["V-08"])
majors = [f[2] for f in fs if f[0] == 1]
assert majors == [0, 0], majors
assert int.from_bytes(V["V-09"], "big") == 1048577 and len(V["V-09"]) == 4
try:
    decode_fields(V["V-10"])
    raise SystemExit("V-10 should overrun")
except AssertionError as e:
    assert "overruns buffer" in str(e), e
fs = decode_fields(V["V-11"])
assert [signed32_from_u64(f[2]) for f in fs if f[0] == 12] == [-19]
fs = decode_fields(V["V-12"])
assert 1 not in [f[0] for f in fs] and [f[0] for f in fs] == [2, 3, 4, 5, 6, 7, 8, 9]
# V-13: outer length prefix 104, Envelope parses completely, inner payload
# is exactly V-02 and still ends with unknown field 99.
assert int.from_bytes(V["V-13"][:4], "big") == 104 and len(V["V-13"]) == 108
fs = decode_fields(V["V-13"][4:])
assert [f[0] for f in fs] == [1, 2, 3, 4, 5, 6, 7, 8, 9]
assert fs[8][2] == V["V-02"], "V-13 inner payload must equal V-02"
fs = decode_fields(fs[8][2])
assert fs[-1] == (99, 0, 1), fs[-1]

print(f"BASE Envelope  ({len(ENVELOPE)} B): {ENVELOPE.hex()}")
print(f"BASE Handshake ({len(HANDSHAKE)} B): {HANDSHAKE.hex()}")
print(f"BASE Authorization ({len(AUTHORIZATION)} B): {AUTHORIZATION.hex()}")
print(f"BASE Control ({len(CONTROL)} B): {CONTROL.hex()}")
for name in sorted(V):
    print(f"{name} ({len(V[name])} B): {V[name].hex()}")
print("ALL CHECKS PASSED")
