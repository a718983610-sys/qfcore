import unittest
import roundtrip as r


class SyntheticCodec(unittest.TestCase):
    def test_actual_software_codec(self):
        result = r.roundtrip("software")
        self.assertEqual(result["encoder"], "libx264")
        self.assertEqual(result["decoded_bytes"], result["input_bytes"])
        self.assertGreater(result["annex_b_bytes"], 0)

    def test_unmodified_and_faults(self):
        originals = r.frames()
        raw = b"".join(originals)
        self.assertEqual(r.assess(raw, originals), "lossless")
        for invalid in (raw[:-1], b"".join(reversed(originals)),
                        originals[0]*len(originals), bytes(len(raw))):
            with self.subTest(length=len(invalid)), self.assertRaises(ValueError):
                r.assess(invalid, originals)
