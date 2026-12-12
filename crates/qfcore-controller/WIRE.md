# QFCT v1 — controller application wire format (registration)

Status: NEW, defined by `crates/qfcore-controller` (this line).
Reason: frozen `proto/qfcore/v1/core.proto` has no device-list,
desktop-frame, input-event-detail or file-transfer messages.
Alignment: error codes reuse PROTOCOL-v1 §8 names; credentials are
the protocol `IssuedAuthorization` (COSE_Sign1, alg -19); the agent
handshake is the unchanged protocol Envelope flow; file manifests /
chunk frames / bitmaps are the protocol QFTM formats; input sequence
numbers follow `InputSequencer` (first 1, strictly consecutive);
coordinates are virtual-screen physical pixels after
`display_compat` logical→physical conversion.

Transport: each QFCT message is one payload in the transport LP4
framing (`send_frame`). Streams: 1 control (auth/list/open), then per
session 1 handshake + 3 channels (desktop/input/file), each channel
stream starts with `CHANNEL_HELLO{kind, session_id, generation}`.

Payload: magic `QFCT` | version u8=1 | type u8 | fields.
Integers big-endian; strings/blobs u32-length-prefixed.
Unknown version/type/capability: reject, never ignore.

Types: 1 AUTH_REQ{account, credential} 2 AUTH_OK{account}
3 ERROR{code,detail,retryable} 4 LIST_REQ 5 LIST_RESP{devices[]}
6 OPEN_REQ{device_id,session_id,generation}
7 OPEN_OK{device_id,displays[]} 8 CHANNEL_HELLO
9 DESKTOP_FRAME{seq,width,height,keyframe,base_seq(MAX=none),codec,payload}
10 KEYFRAME_REQ{last_good_seq(MAX=none)}
11 INPUT_EVENT{input_seq,kind,fields} kinds: 1 move{display,x,y}
2 button{display,x,y,button,down} 3 wheel{display,x,y,dx,dy}
4 key{code,down} 5 text{string}
12 RELEASE_ALL{input_seq,keys[],buttons[]}
13 FILE_LIST_REQ{path} 14 FILE_LIST_RESP{entries[]}
15 FILE_GET_REQ{path,opt manifest,opt bitmap}
16 FILE_MANIFEST{manifest} 17 FILE_CHUNK{chunk_frame}
18 FILE_DONE 19 FILE_PUT_REQ{path,manifest} 20 FILE_BITMAP{bitmap}
21 FILE_ACK{index}

Desktop codec 1 (XOR-RLE): keyframe = XOR vs zeros, delta = XOR vs
previous decoded frame; XOR stream as repeated
(zero_run u32, literal_len u32, literal). BGRA row-major, no padding.
Seq strictly +1; gap => decoder refuses deltas until keyframe,
controller sends KEYFRAME_REQ. TODO(agent-line): tiling / real video
codec for frames over the 1 MiB transport cap.

TODO(server-line): credential provisioning, device-key directory,
production TLS identity. TODO: lease renewal / recovery re-handshake
driving from controller (protocol model exists; no wire message yet).
