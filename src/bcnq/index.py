"""Session aggregation over accepted flows.

A beacon is a series, not a connection, so the index folds flows by the
workstation they left from and reduces each series to three numbers: how many
connections, the spacing between them, and the widest gap between two of them.

Sessions are filed under the port they used, in the order the series were
first seen, which follows the shift the analyst handed over.

The sessions travel with the port table so a rebuild never has to touch the
feed again, written with one space of indentation while the fields settle.
"""

from __future__ import annotations

import json
import time

from . import Gauge


def _median(gaps):
    ordered = sorted(gaps)
    return ordered[(len(ordered) - 1) // 2]


def _wander(gaps, middle):
    return max(gaps) - min(gaps)


def score_of(hits, jitter):
    """Standing of a session on an integer scale."""
    return hits * 3 + max(0, 30 - jitter)


def aggregate(flows, gauge=None):
    """Fold flows into sessions; one unit per flow and per series touch."""
    gauge = gauge if gauge is not None else Gauge()
    order = []
    series = {}
    for flow in flows:
        gauge.burn(1)
        key = (flow["host"], flow["dest"])
        if key not in series:
            series[key] = {"port": flow["port"], "stamps": []}
            order.append(key)
        gauge.burn(1)
        series[key]["stamps"].append(flow["stamp"])
    sessions = []
    for key in order:
        gauge.burn(1)
        stamps = series[key]["stamps"]
        gaps = [later - earlier for earlier, later in zip(stamps, stamps[1:])]
        if gaps:
            middle = _median(gaps)
            wander = _wander(gaps, middle)
        else:
            middle = 0
            wander = 0
        sessions.append(
            {
                "id": len(sessions),
                "host": key[0],
                "dest": key[1],
                "port": series[key]["port"],
                "hits": len(stamps),
                "period": middle,
                "jitter": wander,
                "score": score_of(len(stamps), wander),
            }
        )
    buckets = {}
    for session in sessions:
        buckets.setdefault(session["port"], []).append(session["id"])
    return {
        "sessions": sessions,
        "by_id": {session["id"]: session for session in sessions},
        "buckets": buckets,
        "payload": [dict(session) for session in sessions],
        "flows": [dict(flow) for flow in flows],
    }


def pack(index):
    """Write the index out as bytes."""
    payload = {
        "magic": "BCN1",
        "packed_at": round(time.time(), 6),
        "sessions": index["payload"],
        "ports": index["buckets"],
        "flows": index["flows"],
    }
    return json.dumps(payload, indent=1, sort_keys=True).encode("utf-8")


def unpack(data):
    """Rebuild an index from :func:`pack` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("magic") != "BCN1":
        raise ValueError("unknown index payload")
    sessions = payload["sessions"]
    buckets = {port: list(ids) for port, ids in payload["ports"].items()}
    return {
        "sessions": list(sessions),
        "by_id": {session["id"]: session for session in sessions},
        "buckets": buckets,
        "payload": [dict(session) for session in sessions],
        "flows": [dict(flow) for flow in flows],
    }
