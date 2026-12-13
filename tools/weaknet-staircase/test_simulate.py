import unittest
from simulate import profile, simulate


class Link(unittest.TestCase):
    def test_clean_known_rate_and_drain(self):
        r = simulate([1000, 1000], 0, [(0, 8_000_000)])
        self.assertEqual([(x["start_us"], x["arrived_us"]) for x in r], [(0, 1000), (1000, 2000)])

    def test_packet_spans_three_rates(self):
        # Integral: 500us at 8Mbps + 250us at 4Mbps = 5000 bits, 3000 remain.
        r = simulate([1000], 0, [(0, 8_000_000), (500, 4_000_000), (750, 1_000_000)])
        self.assertEqual(r[0]["finish_us"], 3750)

    def test_idle_then_exact_step(self):
        r = simulate([100,100], 1000, [(0,8_000_000),(1000,800_000)])
        self.assertEqual([x["finish_us"] for x in r], [100,2000])

    def test_sub_microsecond_does_not_accumulate_rounding(self):
        r = simulate([1]*10, 0, [(0,80_000_000)])
        self.assertEqual(r[-1]["finish_us"], 1)

    def test_all_loss_still_consumes_capacity(self):
        r = simulate([1000]*2, 0, [(0,8_000_000)], 1000)
        self.assertEqual([x["arrived_us"] for x in r], [None,None])
        self.assertEqual(r[-1]["finish_us"], 2000)

    def test_seed_replay_and_distinct_loss(self):
        a, b = profile(42), profile(43)
        self.assertEqual(a, profile(42))
        self.assertNotEqual([r["arrived_us"] for r in a["trace"]],
                            [r["arrived_us"] for r in b["trace"]])
        self.assertTrue(0 < a["dropped"] < a["offered"])
        self.assertEqual(a["offered"], a["dropped"] + a["delivered"])

    def test_jitter_bounds_and_loss_independence(self):
        a = simulate([100]*80, 100, [(0, 8_000_000)], 400, 50, 100)
        b = simulate([100]*80, 100, [(0, 8_000_000)], 400)
        self.assertEqual([r["arrived_us"] is None for r in a], [r["arrived_us"] is None for r in b])
        delays = [r["arrived_us"]-r["finish_us"] for r in a if r["arrived_us"] is not None]
        self.assertTrue(all(0 <= x <= 150 for x in delays))
        self.assertGreater(len(set(delays)), 1)

    def test_bad_parameters(self):
        for steps in ([],[(1,1)],[(0,0)],[(0,100),(0,200)]):
            with self.subTest(steps=steps), self.assertRaises(ValueError):
                simulate([1],0,steps)
        for args in (([],0),([0],0),([True],1),([100],-1)):
            with self.assertRaises(ValueError):
                simulate(*args,[(0,100)])
        with self.assertRaises(ValueError):
            simulate([100],0,[(0,1)],1001)


if __name__ == "__main__":
    unittest.main()
