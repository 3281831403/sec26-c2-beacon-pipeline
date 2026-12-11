"""Egress beacon triage pipeline.

Flow records are folded into sessions before anyone asks a question:

    Flow    = {"id": int, "stamp": int, "host": str, "dest": str,
               "port": int, "bytes": int}
    Session = {"id": int, "host": str, "dest": str, "port": int,
               "hits": int, "period": int, "jitter": int, "score": int}
    Hit     = {"id": int, "host": str, "dest": str, "port": int,
               "hits": int, "period": int, "jitter": int, "score": int}
    Spec    = {"port": int, "floor": int, "limit": int}

Every stage charges abstract units for what it touches.  A caller may hand in a
:class:`Gauge`; without one the stage charges a throw-away Gauge, so accounting
never survives a call and two runs over one shift read the same.
"""

__all__ = ["Gauge", "PORTS", "__version__"]

__version__ = "1"

PORTS = (53, 443, 8080, 8443)


class Gauge:
    """Accumulates abstract work units."""

    __slots__ = ("work",)

    def __init__(self):
        self.work = 0

    def burn(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.work += amount

    def zero(self):
        self.work = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Gauge(work=%d)" % self.work
