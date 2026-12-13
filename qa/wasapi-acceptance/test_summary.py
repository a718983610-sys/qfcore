import unittest

from verify_summary import EXPECTED, check, no_duplicates

SHA = "1" * 40


def fixture():
    return dict(EXPECTED, candidate_sha=SHA, frame_count=12, raw_receipt_sha256="a" * 64)


class SummaryTests(unittest.TestCase):
    def test_exact_positive_shape(self):
        check(fixture(), SHA)

    def test_reject_mock_unrun_no_consent_wrong_version_and_capture(self):
        for field, invalid in {
            "status": "NOT_RUN", "backend": "mock", "local_consent": False,
            "frames_after_stop": 1, "recording_saved": True,
            "candidate_sha": "2" * 40, "frame_count": True, "frame_bytes": 3839,
            "raw_receipt_sha256": "0" * 64, "sample_format": "float32",
        }.items():
            with self.subTest(field=field), self.assertRaises(ValueError):
                check(dict(fixture(), **{field: invalid}), SHA)

    def test_reject_audio_fields_and_duplicates(self):
        with self.assertRaises(ValueError):
            check(dict(fixture(), audio_payload="not allowed"), SHA)
        with self.assertRaises(ValueError):
            no_duplicates([("status", "NOT_RUN"), ("status", "PASS")])


if __name__ == "__main__":
    unittest.main()
