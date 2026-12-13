#!/usr/bin/env python3
"""Deterministic one-way, in-memory link; no sockets, wall clock or system settings."""
import argparse
from bisect import bisect_right
from fractions import Fraction
import json
from math import ceil
from random import Random


def integer(value, minimum, maximum, label):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{label} must be an integer in {minimum}..{maximum}")
    return value


def simulate(sizes, interval_us, steps, loss_per_mille=0, delay_us=0,
             jitter_us=0, seed=42):
    """FIFO serialization under time-varying bps; loss occurs AFTER serialization.

    Jitter and loss are independently seeded. Jitter may reorder arrivals;
    records remain in send order. The final rate continues after the last step.
    Inputs are synthetic sizes only, not packet bytes.
    """
    sizes = list(sizes)
    integer(len(sizes), 1, 10000, "packet count")
    for size in sizes:
        integer(size, 1, 1048576, "packet bytes")
    integer(interval_us, 0, 10**9, "interval")
    integer(loss_per_mille, 0, 1000, "loss (per mille)")
    integer(delay_us, 0, 10**9, "delay")
    integer(jitter_us, 0, 10**9, "jitter")
    integer(seed, 0, 2**64 - 1, "seed")
    if not 1 <= len(steps) <= 100:
        raise ValueError("need 1..100 rate steps")
    times, rates = [], []
    for start, bps in steps:
        integer(start, 0, 10**15, "step start")
        integer(bps, 1, 10**12, "bits/s")
        if (not times and start != 0) or (times and start <= times[-1]):
            raise ValueError("steps must start at zero and strictly increase")
        times.append(start)
        rates.append(bps)
    loss_rng, jitter_rng = Random(seed), Random(seed ^ 0xA12C3E45)
    free = Fraction(0)
    result = []
    for seq, size in enumerate(sizes):
        offered = seq * interval_us
        t = max(free, Fraction(offered))
        started = t
        bits = size * 8
        i = bisect_right(times, t) - 1
        while True:
            finish = t + Fraction(bits * 1_000_000, rates[i])
            if i + 1 == len(times) or finish <= times[i + 1]:
                free = finish
                break
            edge = times[i + 1]
            bits -= (edge - t) * rates[i] / 1_000_000
            t = Fraction(edge)
            i += 1
        dropped = loss_rng.randrange(1000) < loss_per_mille
        offset = jitter_rng.randint(-jitter_us, jitter_us)
        arrived = None if dropped else ceil(free + max(0, delay_us + offset))
        result.append(dict(seq=seq, bytes=size, offered_us=offered,
                           start_us=ceil(started), finish_us=ceil(free),
                           arrived_us=arrived))
    return result


def profile(seed):
    steps = [(0, 8_000_000), (40_000, 1_000_000), (120_000, 4_000_000)]
    sizes = [800 + i % 7 * 100 for i in range(200)]
    rows = simulate(sizes, 1000, steps, 100, 15000, 4000, seed)
    latencies = sorted(r["arrived_us"] - r["offered_us"] for r in rows
                       if r["arrived_us"] is not None)
    def q(p):
        return latencies[(len(latencies) * p + 99) // 100 - 1] if latencies else None
    return {"schema": "qfcore.virtual-link.v1", "seed": seed,
            "steps_us_bps": steps, "interval_us": 1000, "delay_us": 15000,
            "jitter_us": 4000, "loss_per_mille": 100, "offered": len(rows),
            "delivered": len(latencies), "dropped": len(rows)-len(latencies),
            "p50_one_way_us": q(50), "p95_one_way_us": q(95),
            "last_finish_us": rows[-1]["finish_us"], "trace": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--trace", action="store_true", help="include per-packet virtual timestamps")
    ns = parser.parse_args()
    try:
        report = profile(ns.seed)
    except ValueError as exc:
        parser.error(str(exc))
    if not ns.trace:
        del report["trace"]
    print(json.dumps(report, sort_keys=True))
