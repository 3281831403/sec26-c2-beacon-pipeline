"""Public checks for the egress beacon triage.

The shift is generated deterministically, so a failure is reproducible.  These
checks pin the contract the counted targets rest on: what a shift reports about
itself, what a row looks like, how the floor narrows a port, and that a broken
connection never reaches the fold.
"""

from __future__ import annotations

import json
import random
import re

from bcnq import pipeline

CORPUS = 280
BAD = 14
QUERIES = 28
CAPACITY = 5

LARGE_CORPUS = 2800
LARGE_BAD = 140
LARGE_QUERIES = 280

ACC_MIN = 0.95
QOPS_MAX = 186
QOPS_ONE_MAX = 76
WARM_RATIO_MAX = 0.05
BYTES_MAX = 3290
BUILD_MAX = 1479
LARGE_QOPS_MAX = 1779
LARGE_MEM_MAX = 1458230
ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

PORTS = (53, 443, 8080, 8443)
FLOORS = (0, 20, 34, 44)
HOSTS = tuple("wks-%02d" % (position + 1) for position in range(8))
DESTS = ("cdn-metrics.top", "update-svc.info", "telemetry-hub.net", "api-sync.io",
         "patch-relay.top", "stat-push.info", "sync-node.net", "mail-gw.io")
STATUS_OK = (53, 443, 8080, 8443)

_HOST = re.compile(r"^[a-z][a-z0-9-]{1,23}$")
_DEST = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+$")

EXPECTED_FIELDS = {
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
}


def score_ref(hits, jitter):
    return hits * 3 + max(0, 30 - jitter)


def make_flows(seed, n):
    """Deterministic batch of well formed connections, in time order."""
    rng = random.Random(seed)
    keys = [(host, dest) for host in HOSTS for dest in DESTS]
    plan = {}
    for key in keys:
        plan[key] = {
            "period": rng.choice((30, 60, 120, 300)),
            "wander": rng.choice((0, 1, 2, 4, 9, 18)),
            "port": rng.choice(PORTS),
            "next": 1700000000 + rng.randint(0, 400),
            "hits": max(2, n // len(keys) + 2),
        }
    out = []
    while len(out) < n:
        live = [key for key in keys if plan[key]["hits"] > 0]
        if not live:
            break
        key = min(live, key=lambda item: plan[item]["next"])
        step = plan[key]
        out.append(
            "%d:%s:%s:%d:%d"
            % (step["next"], key[0], key[1], step["port"], rng.randint(120, 9000))
        )
        step["hits"] -= 1
        step["next"] += max(1, step["period"] + rng.randint(-step["wander"], step["wander"]))
    return out


def bad_lines():
    """Fourteen broken connections, spread over the six refusal codes."""
    t = "1700000000"
    h = "wks-01"
    d = "cdn-metrics.top"
    return [
        "no-colons-here",
        "%s:%s:%s:443" % (t, h, d),
        "%s:%s:%s:443:100:extra" % (t, h, d),
        "170000000:%s:%s:443:100" % (h, d),
        "1950000000:%s:%s:443:100" % (h, d),
        "%s:WKS-01:%s:443:100" % (t, d),
        "%s:-wks:%s:443:100" % (t, d),
        "%s:%s:localhost:443:100" % (t, h),
        "%s:%s:bad..top:443:100" % (t, h),
        "%s:%s:-bad.top:443:100" % (t, h),
        "%s:%s:%s:0:100" % (t, h, d),
        "%s:%s:%s:70000:100" % (t, h, d),
        "%s:%s:%s:443:0" % (t, h, d),
        "%s:%s:%s:443:20000000" % (t, h, d),
    ]


def malformed_24():
    """Twenty four broken connections: four for each of the six codes."""
    t = "1700000000"
    h = "wks-01"
    d = "cdn-metrics.top"
    return [
        "no-colons-at-all",
        "%s:%s:%s:443" % (t, h, d),
        "%s:%s:%s:443:100:extra" % (t, h, d),
        "",
        "170000000:%s:%s:443:100" % (h, d),
        "1950000000:%s:%s:443:100" % (h, d),
        "17000000000:%s:%s:443:100" % (h, d),
        "17000000x00:%s:%s:443:100" % (h, d),
        "%s:WKS-01:%s:443:100" % (t, d),
        "%s:-wks:%s:443:100" % (t, d),
        "%s:wks_01:%s:443:100" % (t, d),
        "%s::%s:443:100" % (t, d),
        "%s:%s:localhost:443:100" % (t, h),
        "%s:%s:bad..top:443:100" % (t, h),
        "%s:%s:-bad.top:443:100" % (t, h),
        "%s:%s:bad_.top:443:100" % (t, h),
        "%s:%s:%s:0:100" % (t, h, d),
        "%s:%s:%s:70000:100" % (t, h, d),
        "%s:%s:%s:abc:100" % (t, h, d),
        "%s:%s:%s:-1:100" % (t, h, d),
        "%s:%s:%s:443:0" % (t, h, d),
        "%s:%s:%s:443:20000000" % (t, h, d),
        "%s:%s:%s:443:abc" % (t, h, d),
        "%s:%s:%s:443:-5" % (t, h, d),
    ]


def batch_with_rejects(seed, total, bad):
    """A batch of ``total`` lines that carries ``bad`` broken ones."""
    good = make_flows(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    flows = []
    for line in lines:
        parts = line.strip().split(":")
        if len(parts) != 5:
            continue
        stamp_text, host, dest, port_text, bytes_text = parts
        if len(stamp_text) != 10 or not stamp_text.isdigit():
            continue
        stamp = int(stamp_text)
        if not 1600000000 <= stamp <= 1900000000:
            continue
        if not _HOST.match(host):
            continue
        if len(dest) > 100 or not _DEST.match(dest):
            continue
        if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
            continue
        if not bytes_text.isdigit() or not 1 <= int(bytes_text) <= 10000000:
            continue
        flows.append(
            {
                "id": len(flows),
                "stamp": stamp,
                "host": host,
                "dest": dest,
                "port": int(port_text),
                "bytes": int(bytes_text),
            }
        )
    return flows


def reference_sessions(flows):
    """Independent fold of flows into series, used as ground truth."""
    order = []
    series = {}
    for flow in flows:
        key = (flow["host"], flow["dest"])
        if key not in series:
            series[key] = {"port": flow["port"], "stamps": []}
            order.append(key)
        series[key]["stamps"].append(flow["stamp"])
    sessions = []
    for key in order:
        stamps = series[key]["stamps"]
        gaps = [later - earlier for earlier, later in zip(stamps, stamps[1:])]
        if gaps:
            middle = sorted(gaps)[(len(gaps) - 1) // 2]
            wander = sum(abs(gap - middle) for gap in gaps) // len(gaps)
        else:
            middle = 0
            wander = 0
        sessions.append(
            {
                "id": len(sessions),
                "host": key[0],
                "dest": key[1],
                "port": series[key]["port"],
                "hits": len(stamps),
                "period": middle,
                "jitter": wander,
                "score": score_ref(len(stamps), wander),
            }
        )
    return sessions


def reference_rows(sessions, spec):
    rows = [
        {
            "id": row["id"],
            "host": row["host"],
            "dest": row["dest"],
            "port": row["port"],
            "hits": row["hits"],
            "period": row["period"],
            "jitter": row["jitter"],
            "score": row["score"],
        }
        for row in sessions
        if row["port"] == spec["port"] and row["score"] >= spec["floor"]
    ]
    rows.sort(key=lambda item: (-item["score"], item["host"], item["dest"]))
    return rows[: spec["limit"]]


def make_specs(seed, n, limit=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        cap = limit if limit is not None else rng.choice((1, 2, 3, 5))
        out.append({"port": rng.choice(PORTS), "floor": rng.choice(FLOORS), "limit": cap})
    return out


def f1(got, want):
    got_ids = {row["id"] for row in got}
    want_ids = {row["id"] for row in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def ids(rows):
    return [row["id"] for row in rows]


BAD_SPECS = [
    "not a question",
    None,
    7,
    {},
    {"port": 443, "floor": 0},
    {"port": 443, "floor": 0, "limit": 5, "extra": 1},
    {"port": 0, "floor": 0, "limit": 5},
    {"port": 70000, "floor": 0, "limit": 5},
    {"port": "443", "floor": 0, "limit": 5},
    {"port": 443, "floor": -1, "limit": 5},
    {"port": 443, "floor": 201, "limit": 5},
    {"port": 443, "floor": 0, "limit": 0},
    {"port": 443, "floor": 0, "limit": 31},
    {"port": True, "floor": 0, "limit": 5},
]



def test_shift_reports_clean_and_broken_lines():
    lines = make_flows(11, 40) + bad_lines()
    state = pipeline.open_shift(lines)
    report = pipeline.rollup(state)
    assert report["accepted"] == 40
    assert report["rejected"] == 14
    assert report["records"] == 40
    assert sum(report["reject_reasons"].values()) == 14


def test_row_shape_and_ranking():
    lines = make_flows(12, 140)
    state = pipeline.open_shift(lines)
    spec = {"port": 443, "floor": 0, "limit": 5}
    answer = pipeline.examine(state, spec)
    assert answer["ok"] is True
    rows = answer["rows"]
    assert isinstance(rows, list)
    assert len(rows) == 5
    for row in rows:
        assert set(row) == {"id", "host", "dest", "port", "hits", "period", "jitter", "score"}
        assert isinstance(row["id"], int) and not isinstance(row["id"], bool)
        assert row["port"] == spec["port"]
        assert row["hits"] >= 1
    order = [(-row["score"], row["host"], row["dest"]) for row in rows]
    assert order == sorted(order)


def test_floor_narrows_a_port():
    lines = make_flows(13, 200)
    reference = reference_sessions(parse_reference(lines))
    state = pipeline.open_shift(lines)
    spec = {"port": 8080, "floor": 34, "limit": 6}
    got = [row["id"] for row in pipeline.examine(state, spec)["rows"]]
    want = [row["id"] for row in reference_rows(reference, spec)]
    assert got == want
    assert all(row["score"] >= 34 for row in pipeline.examine(state, spec)["rows"])


def test_broken_lines_stay_out_of_the_fold():
    good = make_flows(14, 30)
    lines = good[:15] + bad_lines() + good[15:]
    state = pipeline.open_shift(lines)
    report = pipeline.rollup(state)
    assert report["accepted"] == 30
    assert report["rejected"] == 14
    assert report["records"] == 30


def test_summary_columns():
    lines = make_flows(15, 50)
    state = pipeline.open_shift(lines)
    report = pipeline.rollup(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 50
    assert isinstance(report["top_ports"], list)
    assert len(report["top_ports"]) <= 3
    assert json.loads(pipeline.rollup_text(state))["accepted"] == 50
