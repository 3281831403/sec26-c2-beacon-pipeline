"""Shift summary.

The summary is what most people read, so it stays small and flat: eleven fields
of counters plus the top ports, rendered in a fixed order.  Nothing in it is
read from the wall clock, so two builds of one shift summarize identically.
"""

from __future__ import annotations

import json

FIELDS = (
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "sessions",
    "requests",
    "rows",
    "cache_hits",
    "cache_misses",
    "top_ports",
    "version",
)


def _top_ports(index):
    """The three ports with the most sessions, busiest first, ties by port."""
    counts = {}
    for session in index["sessions"]:
        port = session["port"]
        counts[port] = counts.get(port, 0) + 1
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [port for port, _count in ordered[:3]]


def accumulate(state):
    """Collect the counters for a shift."""
    stats = state["stats"]
    index = state["index"]
    cache = state["cache"]
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        "records": int(stats.get("accepted", 0)),
        "sessions": len(index["sessions"]),
        "requests": int(stats.get("requests", 0)),
        "rows": int(stats.get("rows", 0)),
        "cache_hits": int(cache.hits),
        "cache_misses": int(cache.misses),
        "top_ports": _top_ports(index),
        "version": "1",
    }


def stringify(report):
    """Render a summary as text, always in the same field order."""
    return json.dumps({field: report[field] for field in FIELDS}, indent=1)
