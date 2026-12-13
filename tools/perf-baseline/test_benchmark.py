import unittest
from unittest.mock import patch
from benchmark import benchmark, measure


class Perf(unittest.TestCase):
    def test_warmup_and_quantiles(self):
        with patch("benchmark.time.perf_counter_ns", side_effect=[0,100,100,105,105,115,115,131]):
            calls = []
            stats = measure(lambda: calls.append(1), 3, 1, 2)
        self.assertEqual(len(calls), 8)
        self.assertEqual(stats["raw"], [2.5, 5, 8])
        self.assertEqual((stats["p50"], stats["p95"]), (5, 8))

    def test_bounded_inputs(self):
        for args in ((0, 1, 1), (201, 0, 1), (1, -1, 1), (1, 51, 1), (1, 0, 0)):
            with self.assertRaises(ValueError):
                measure(lambda: None, *args)

    def test_reference_and_hash(self):
        report = benchmark(2, 0)
        self.assertEqual(report["wire_bytes"], 1030)
        self.assertEqual(set(report["cases"]), {"artifact-4096B", "artifact-1048576B",
                                               "wire-ref-encode", "wire-ref-decode"})
        for case in report["cases"].values():
            self.assertEqual(len(case["raw"]), 2)
            self.assertLessEqual(case["p50"], case["p95"])
            self.assertGreater(case["p50"], 0)


if __name__ == "__main__":
    unittest.main()
