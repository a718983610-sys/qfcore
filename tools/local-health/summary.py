#!/usr/bin/env python3
"""Reduce a QFCore HealthSnapshot JSON to a fixed, numeric-only local report."""
import json
import sys

LIMIT = 65_536
U64_MAX = (1 << 64) - 1
HEALTH = ("uptime_ms", "devices_online", "devices_total", "sessions_active")
METRICS = ("connections_total", "sessions_opened", "sessions_closed", "queue_dropped")


def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def number(value):
    if type(value) is not int or not 0 <= value <= U64_MAX:
        raise ValueError("expected unsigned 64-bit integer")
    return value


def summary(raw):
    if not raw or len(raw) > LIMIT:
        raise ValueError("input exceeds size limit or is empty")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(obj, dict) or "bundle" in obj:
        raise ValueError("expected a health snapshot, not a diagnostic bundle")
    metrics = obj.get("metrics")
    if not isinstance(metrics, dict):
        raise ValueError("metrics absent")
    result = {k: number(obj.get(k)) for k in HEALTH}
    result.update((k, number(metrics.get(k))) for k in METRICS)
    buckets = metrics.get("rejections_by_code")
    if not isinstance(buckets, dict):
        raise ValueError("missing rejection counters")
    # Never emit error labels or arbitrary unknown fields; no free-text channels.
    result["rejections_total"] = number(sum(number(n) for n in buckets.values()))
    return result


def main():
    try:
        out = summary(sys.stdin.buffer.read(LIMIT + 1))
    except (ValueError, RecursionError):
        # Input can contain identifiers or secrets: don't print parser exceptions.
        print("invalid QFCore health snapshot", file=sys.stderr)
        return 2
    print(json.dumps(out, separators=(",", ":"), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
