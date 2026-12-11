"""Shift summary.

The summary is what most people read, so it stays small and flat: counters plus
the request tally, rendered with a readable layout because it is pasted into
tickets.  The wall clock reading is kept so a slow shift can be spotted without
extra tooling.
"""

from __future__ import annotations

import json
import time


def accumulate(state):
    """Collect the counters for a shift."""
    stats = state["stats"]
    index = state["index"]
    return {
        "accepted": int(stats.get("seen", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        "records": int(stats.get("accepted", 0)),
        "sessions": len(index["sessions"]),
        "requests": int(stats.get("requests", 0)),
        "rows": int(stats.get("rows", 0)),
        "version": "1",
        "elapsed_ms": round(time.time() % 1000.0, 6),
    }


def stringify(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1)
