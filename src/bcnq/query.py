"""Question screening and row assembly.

A question names a port, a floor on the standing and a cap on rows.  Screening
is strict: anything that is not a plain dict with exactly the three integer
keys is refused with a reason, so a malformed question never reaches the index
and never changes a tally.

Assembly reads the port bucket, which is already in rank order, walks it once
keeping only sessions over the floor, and cuts at the cap.  The first ``limit``
rows are a prefix of the same ranking a larger cap would read, so a small
question never disagrees with a wide one about ordering.

The cache key names the question and the rows it may read.  A hit is served
from the store without touching the index, so a repeated question costs nothing.
"""

from __future__ import annotations

from . import Gauge

FLOOR_MAX = 200
CAP_MAX = 30


def screen(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if set(spec) != {"port", "floor", "limit"}:
        return False, "bad_shape"
    port = spec["port"]
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return False, "bad_port"
    floor = spec["floor"]
    if isinstance(floor, bool) or not isinstance(floor, int) or not 0 <= floor <= FLOOR_MAX:
        return False, "bad_floor"
    limit = spec["limit"]
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= CAP_MAX:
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
    key = (port, floor, limit)
    cached = cache.borrow(key)
    if cached is not None:
        return cached
    gauge.burn(1)
    rows = []
    by_id = index["by_id"]
    for sid in index["buckets"].get(port, ()):
        session = by_id[sid]
        if session["score"] >= floor:
            rows.append(_hit(session))
            if len(rows) >= limit:
                break
    cache.deposit(key, rows)
    return [dict(row) for row in rows]
