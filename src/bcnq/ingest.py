"""Intake for the egress sensor feed.

One connection is five colon separated facts:
``stamp:host:dest:port:bytes``.  A line is accepted only when every field is
well formed: the stamp is a ten digit epoch inside the sensor window, the host
and destination match the sensor naming rules, the port names a real service
and the byte count is positive and bounded.  Anything else is refused with the
code of the first field that failed, so the refusal tally always adds up to the
number of broken lines.

A line costs one unit to frame; an accepted connection costs one more to take
in.  Refused lines cost only the framing unit.
"""

from __future__ import annotations

import re

from . import Gauge

STAMP_MIN = 1600000000
STAMP_MAX = 1900000000
BYTES_MAX = 10000000
PORT_MAX = 65535
DEST_MAX = 100

_HOST = re.compile(r"^[a-z][a-z0-9-]{1,23}$")
_DEST = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+$")


def _screen(line):
    """Read one line; ``(record, reason)`` with exactly one of the two set."""
    parts = line.strip().split(":")
    if len(parts) != 5:
        return None, "bad_fields"
    stamp_text, host, dest, port_text, bytes_text = parts
    if len(stamp_text) != 10 or not stamp_text.isdigit():
        return None, "bad_stamp"
    stamp = int(stamp_text)
    if not STAMP_MIN <= stamp <= STAMP_MAX:
        return None, "bad_stamp"
    if not _HOST.match(host):
        return None, "bad_host"
    if len(dest) > DEST_MAX or not _DEST.match(dest):
        return None, "bad_dest"
    if not port_text.isdigit():
        return None, "bad_port"
    port = int(port_text)
    if not 1 <= port <= PORT_MAX:
        return None, "bad_port"
    if not bytes_text.isdigit():
        return None, "bad_bytes"
    nbytes = int(bytes_text)
    if not 1 <= nbytes <= BYTES_MAX:
        return None, "bad_bytes"
    return (stamp, host, dest, port, nbytes), ""


def scan(lines, gauge=None, reasons=None):
    """Yield accepted connections as compact ``(stamp, host, dest, port, bytes)``.

    Refusals are tallied into ``reasons`` as they happen, so a caller that folds
    the records on the fly never has to hold the whole shift in memory.
    """
    gauge = gauge if gauge is not None else Gauge()
    reasons = reasons if reasons is not None else {}
    for line in lines:
        gauge.burn(1)
        record, reason = _screen(line)
        if record is None:
            reasons[reason] = reasons.get(reason, 0) + 1
            continue
        gauge.burn(1)
        yield record


def parse_flows(lines, gauge=None):
    """Split raw lines into flows; returns ``(flows, reasons)``."""
    flows = []
    reasons = {}
    for stamp, host, dest, port, nbytes in scan(lines, gauge, reasons):
        flows.append(
            {
                "id": len(flows),
                "stamp": stamp,
                "host": host,
                "dest": dest,
                "port": port,
                "bytes": nbytes,
            }
        )
    return flows, reasons
