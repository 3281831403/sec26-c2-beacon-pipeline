"""Session aggregation over accepted flows.

A beacon is a series, not a connection, so the index folds flows by the
workstation and destination they reached, reducing each series to three
numbers: how many connections, the median spacing between them, and the mean
absolute gap around that spacing.

Sessions are filed under the port they used, in the order the series were first
seen.  Every session carries the rank it will be read in: score first, then the
workstation and destination so ties never depend on arrival order.  A rebuild
from the same feed therefore ranks the same way, whatever the caller asked
before.

The sessions and the port table are the whole index, so a rebuild never has to
touch the feed again.  The dump is written without wall clock readings or
indentation, with its keys and rows in a fixed order, so two builds of one shift
produce the same bytes.
"""

from __future__ import annotations

import json

from . import Gauge


def _median(ordered):
    return ordered[(len(ordered) - 1) // 2]


def _wander(gaps, middle):
    if not gaps:
        return 0
    return sum(abs(gap - middle) for gap in gaps) // len(gaps)


def score_of(hits, jitter):
    """Standing of a session on an integer scale."""
    return hits * 3 + max(0, 30 - jitter)


def rank_key(session):
    """Order sessions are read in: strongest first, then name, then destination."""
    return (-session["score"], session["host"], session["dest"])


class Fold:
    """Incremental fold of accepted connections into sessions."""

    __slots__ = ("gauge", "order", "series")

    def __init__(self, gauge):
        self.gauge = gauge
        self.order = []
        self.series = {}

    def add(self, stamp, host, dest, port):
        self.gauge.burn(1)
        key = (host, dest)
        state = self.series.get(key)
        if state is None:
            state = self.series[key] = {"port": port, "stamps": [stamp]}
            self.order.append(key)
        else:
            state["stamps"].append(stamp)
        return key

    def build(self):
        sessions = []
        for key in self.order:
            self.gauge.burn(1)
            state = self.series[key]
            stamps = state["stamps"]
            if len(stamps) > 1:
                gaps = [later - earlier for earlier, later in zip(stamps, stamps[1:])]
                gaps.sort()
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
                    "port": state["port"],
                    "hits": len(stamps),
                    "period": middle,
                    "jitter": wander,
                    "score": score_of(len(stamps), wander),
                }
            )
        # ``sessions`` stays in arrival order; ``ranked`` holds the ids in read
        # order, and ``buckets`` files those ids under their port.
        ranked = sorted(sessions, key=rank_key)
        buckets = {}
        for session in ranked:
            buckets.setdefault(session["port"], []).append(session["id"])
        return {
            "sessions": sessions,
            "by_id": {session["id"]: session for session in sessions},
            "buckets": buckets,
            "payload": sessions,
        }

    def finish(self):
        index = self.build()
        self.order = None
        self.series = None
        return index


def aggregate(flows, gauge=None):
    """Fold materialized flows into sessions."""
    gauge = gauge if gauge is not None else Gauge()
    fold = Fold(gauge)
    for flow in flows:
        fold.add(flow["stamp"], flow["host"], flow["dest"], flow["port"])
    return fold.finish()


def pack(index):
    """Write the index out as bytes, identical for identical shifts."""
    payload = {
        "magic": "BCN1",
        "sessions": [
            [s["id"], s["host"], s["dest"], s["port"], s["hits"],
             s["period"], s["jitter"], s["score"]]
            for s in index["sessions"]
        ],
        "ports": {str(port): list(ids) for port, ids in sorted(index["buckets"].items())},
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def unpack(data):
    """Rebuild an index from :func:`pack` output, ranked exactly as before."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("magic") != "BCN1":
        raise ValueError("unknown index payload")
    sessions = [
        {
            "id": row[0],
            "host": row[1],
            "dest": row[2],
            "port": row[3],
            "hits": row[4],
            "period": row[5],
            "jitter": row[6],
            "score": row[7],
        }
        for row in payload["sessions"]
    ]
    buckets = {int(port): list(ids) for port, ids in payload["ports"].items()}
    return {
        "sessions": sessions,
        "by_id": {session["id"]: session for session in sessions},
        "buckets": buckets,
        "payload": sessions,
    }
