import unittest

from binding_roundtrip import prove, fill_frame, unpack
from roundtrip import N, frames


class BindingCodec(unittest.TestCase):
    def test_software(self):
        r = prove("software")
        self.assertEqual((r["encoder"], r["decoded_frames"]), ("libx264", N))
        self.assertGreater(r["annex_b_bytes"], 0)

    def test_plane_pack(self):
        source = frames()[3]
        self.assertEqual(unpack(fill_frame(source, 3)), source)
