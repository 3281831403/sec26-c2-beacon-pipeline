"""End to end wiring for one shift of egress traffic.

``open_shift`` screens raw lines, folds the accepted connections into sessions
as they are read, and returns the state later calls work against.  The shift is
taken as an iterable so a caller can hand in a generator and the whole feed
never has to be held in memory beside the (heavily reduced) index.

``examine`` answers one question and refuses a malformed one without touching
the index or any counter.  ``rollup`` and ``rollup_text`` expose the shift
summary.
"""

from __future__ import annotations

from . import Gauge
from .cache import Cache
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 5


def open_shift(lines, capacity=DEFAULT_CAPACITY, gauge=None):
    """Build the state for a shift of raw lines."""
    gauge = gauge if gauge is not None else Gauge()
    reasons = {}
    seen = 0
    fold = index_mod.Fold(gauge)
    for stamp, host, dest, port, _nbytes in ingest_mod.scan(lines, gauge, reasons):
        fold.add(stamp, host, dest, port)
        seen += 1
    index_obj = fold.finish()
    rejected = sum(reasons.values())
    return {
        "capacity": int(capacity),
        "index": index_obj,
        "cache": Cache(capacity),
        "gauge": Gauge(),
        "stats": {
            "seen": seen + rejected,
            "accepted": seen,
            "rejected": rejected,
            "reject_reasons": reasons,
            "requests": 0,
            "rows": 0,
        },
    }


def examine(state, spec):
    """Answer one question; ``{"ok": bool, "reason": str, "rows": [...]}``."""
    ok, reason = query_mod.screen(spec)
    if not ok:
        return {"ok": False, "reason": reason, "rows": []}
    rows = query_mod.draw(state["index"], state["cache"], spec, state["gauge"])
    state["stats"]["requests"] += 1
    state["stats"]["rows"] += len(rows)
    return {"ok": True, "reason": "", "rows": rows}


def rollup(state):
    """Return the shift summary for a state."""
    return report_mod.accumulate(state)


def rollup_text(state):
    """Return the rendered shift summary for a state."""
    return report_mod.stringify(report_mod.accumulate(state))
