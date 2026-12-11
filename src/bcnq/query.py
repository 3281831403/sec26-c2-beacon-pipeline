"""Question screening and row assembly.

A question names a port, a floor on the standing and a cap on rows.  Screening
stays light: the caller is the review entry point and the pieces are typed
there, so only the shape of the question is looked at.

Assembly sweeps the port bucket for sessions over the floor, keeps them in the
order they were folded and trims to the cap, so a cap never looks at more rows
than the caller asked for.
"""

from __future__ import annotations

from . import Gauge, PORTS

FLOOR_MAX = 200
CAP_MAX = 30


def screen(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    port = spec.get("port")
    if isinstance(port, bool) or not isinstance(port, int):
        return False, "bad_port"
    floor = spec.get("floor")
    if isinstance(floor, bool) or not isinstance(floor, int):
        return False, "bad_floor"
    limit = spec.get("limit")
    if isinstance(limit, bool) or not isinstance(limit, int):
        return False, "bad_limit"
    return True, ""


def _hit(session):
    return {
        "id": session["id"],
        "host": session["host"],
        "dest": session["dest"],
        "port": session["port"],
        "hits": session["hits"],
        "period": session["period"],
        "jitter": session["jitter"],
        "score": session["score"],
    }


def draw(index, cache, spec, gauge=None):
    """Assemble the rows for an already screened question."""
    gauge = gauge if gauge is not None else Gauge()
    port = spec["port"]
    floor = spec["floor"]
    limit = spec["limit"]
    key = (port, limit)
    cached = cache.borrow(key)
    if cached is not None:
        return cached
    gauge.burn(1)
    rows = []
    by_id = index["by_id"]
    for sid in index["buckets"].get(port, ()):
        gauge.burn(1)
        session = by_id[sid]
        if session["score"] >= floor:
            rows.append(_hit(session))
            gauge.burn(1)
    rows.sort(key=lambda row: (row["host"], row["dest"]))
    del rows[limit:]
    cache.deposit(key, rows)
    return rows
