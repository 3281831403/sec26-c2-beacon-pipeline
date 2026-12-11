"""End to end wiring for one shift of egress traffic.

``open_shift`` turns raw lines into the state later calls work against;
``examine`` answers one question; ``rollup`` and ``rollup_text`` expose the
shift summary.  The shift goes to the intake in one piece so an incident can be
replayed without the caller keeping the lines around.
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
    flows, reasons = ingest_mod.parse_flows(lines, gauge)
    index_obj = index_mod.aggregate(flows, gauge)
    return {
        "capacity": DEFAULT_CAPACITY,
        "flows": flows,
        "index": index_obj,
        "cache": Cache(DEFAULT_CAPACITY),
        "gauge": Gauge(),
        "stats": {
            "seen": len(lines),
            "accepted": len(lines),
            "rejected": 0,
            "reject_reasons": reasons,
            "requests": 0,
            "rows": 0,
        },
    }


def examine(state, spec):
    """Answer one question; ``{"ok": bool, "reason": str, "rows": [...]}``."""
    rows = query_mod.draw(state["index"], state["cache"], spec, state["gauge"])
    state["stats"]["requests"] += 1
    return {"ok": True, "reason": "", "rows": rows}


def rollup(state):
    """Return the shift summary for a state."""
    return report_mod.accumulate(state)


def rollup_text(state):
    """Return the rendered shift summary for a state."""
    return report_mod.stringify(report_mod.accumulate(state))
