"""Intake for the egress sensor feed.

One connection is five colon separated facts:
``stamp:host:dest:port:bytes``.  The sensors are tuned by the network team and
rarely hand over rubbish, so intake keeps to the framing: five pieces means a
flow, and the numbers inside are read as they come.

A line costs four units for the framing plus two per piece it looks at.
"""

from __future__ import annotations

import re

from . import Gauge

STAMP_MIN = 1600000000
STAMP_MAX = 1900000000
BYTES_MAX = 10000000

_HOST = re.compile(r"^[a-z][a-z0-9-]{1,23}$")
_DEST = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+$")


def parse_flows(lines, gauge=None):
    """Split raw lines into flows; returns ``(flows, reasons)``."""
    gauge = gauge if gauge is not None else Gauge()
    flows = []
    reasons = {}

    def refuse(code):
        reasons[code] = reasons.get(code, 0) + 1

    for line in lines:
        gauge.burn(4)
        parts = line.strip().split(":")
        if len(parts) != 5:
            refuse("bad_fields")
            continue
        stamp_text, host, dest, port_text, bytes_text = parts
        gauge.burn(2)
        if not stamp_text.isdigit():
            refuse("bad_stamp")
            continue
        gauge.burn(2)
        if not host:
            refuse("bad_host")
            continue
        gauge.burn(2)
        if "." not in dest:
            refuse("bad_dest")
            continue
        gauge.burn(2)
        if not (port_text.isdigit() or port_text == ""):
            refuse("bad_port")
            continue
        gauge.burn(2)
        if not bytes_text.isdigit():
            refuse("bad_bytes")
            continue
        flows.append(
            {
                "id": len(flows),
                "stamp": int(stamp_text),
                "host": host,
                "dest": dest,
                "port": int(port_text or 0),
                "bytes": int(bytes_text),
            }
        )
    return flows, reasons
