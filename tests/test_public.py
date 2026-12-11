"""Public checks for the heap trace report.

The trace is generated deterministically, so a failure is reproducible.  These
checks pin what a batch says about itself, what a row looks like, how the floor
trims a row list, and that a broken line never reaches the table.
"""

from __future__ import annotations

import json
import random
import re

from uaf import pipeline

CORPUS = 260
BAD = 13

SUBJECTS = (
    "h-slab",
    "h-arena",
    "h-ring",
    "h-temp",
    "h-pool",
)
POINTS = tuple("p%04x" % (index * 37 % 4096) for index in range(24))
FLOORS = (0, 1, 2, 3, 4)

ROW_FIELDS = ("ptr", "kinds", "events")

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "pointers",
    "requests",
    "served",
    "memo_hits",
    "memo_misses",
    "top_pools",
    "version",
}

POOL_RE = re.compile("^h-[a-z]{3,7}$")
PTR_RE = re.compile("^p[0-9a-f]{4}$")
DEC_RE = re.compile("^[0-9]{1,4}$")
SIZE_RE = re.compile("^[0-9]{1,5}$")


def make_lines(seed, n):
    rng = random.Random(seed)
    out = []
    for seat in range(n):
        pool = SUBJECTS[seat] if seat < len(SUBJECTS) else rng.choice(SUBJECTS)
        point = rng.choice(POINTS)
        seq = seat + 1
        roll = rng.random()
        if roll < 0.42:
            out.append("%s:%s:alloc:%d:%d" % (pool, point, seq, rng.randint(1, 65536)))
        elif roll < 0.64:
            out.append("%s:%s:free:%d:0" % (pool, point, seq))
        elif roll < 0.82:
            out.append("%s:%s:read:%d:0" % (pool, point, seq))
        else:
            out.append("%s:%s:write:%d:0" % (pool, point, seq))
    return out


def bad_lines():
    return [
        "h-slab:p00aa:alloc:1",
        "",
        "h-slab:p00aa:alloc:1:64:extra",
        "H-SLAB:p00aa:alloc:1:64",
        "slab:p00aa:alloc:1:64",
        "h-slab:q00aa:alloc:1:64",
        "h-slab:p00AA:alloc:1:64",
        "h-slab:p00aa:malloc:1:64",
        "h-slab:p00aa:ALLOC:1:64",
        "h-slab:p00aa:alloc:0:64",
        "h-slab:p00aa:alloc:10000:64",
        "h-slab:p00aa:alloc:1:0",
        "h-slab:p00aa:free:1:64",
    ]


def parse_reference(lines):
    pending = []
    for line in lines:
        parts = line.strip().split(":")
        if len(parts) != 5:
            continue
        pool, point, op, seq_text, size_text = parts
        if not POOL_RE.match(pool) or not PTR_RE.match(point):
            continue
        if op not in ("alloc", "free", "read", "write"):
            continue
        if not DEC_RE.match(seq_text) or not SIZE_RE.match(size_text):
            continue
        seq, size = int(seq_text), int(size_text)
        if not 1 <= seq <= 9999:
            continue
        if op == "alloc":
            if not 1 <= size <= 65536:
                continue
        elif size_text != "0":
            continue
        pending.append(
            {"pool": pool, "ptr": point, "op": op, "seq": seq, "size": size}
        )
    faults = ["clean"] * len(pending)
    order = sorted(range(len(pending)), key=lambda seat: (pending[seat]["seq"], seat))
    alive = {}
    for seat in order:
        item = pending[seat]
        token = (item["pool"], item["ptr"])
        if item["op"] == "alloc":
            if token in alive:
                faults[seat] = "double_alloc"
            else:
                alive[token] = item["size"]
        elif item["op"] == "free":
            if token not in alive:
                faults[seat] = "double_free"
            else:
                del alive[token]
        elif token not in alive:
            faults[seat] = "use_after_free"
    return [
        {
            "id": seat,
            "pool": item["pool"],
            "ptr": item["ptr"],
            "op": item["op"],
            "seq": item["seq"],
            "size": item["size"],
            "fault": faults[seat],
        }
        for seat, item in enumerate(pending)
    ]


def rank(row):
    return (-row["kinds"], -row["events"], row["ptr"])


def reference_rows(records, spec):
    slots = {}
    for record in records:
        if record["pool"] != spec["pool"]:
            continue
        slot = slots.setdefault(record["ptr"], {"kinds": set(), "events": 0})
        slot["events"] += 1
        if record["fault"] != "clean":
            slot["kinds"].add(record["fault"])
    rows = [
        {"ptr": point, "kinds": len(slot["kinds"]), "events": slot["events"]}
        for point, slot in slots.items()
        if len(slot["kinds"]) >= spec["min_kinds"]
    ]
    rows.sort(key=rank)
    return rows[: spec["take"]]


def spec_at(pool, floor, take):
    return {"pool": pool, "min_kinds": floor, "take": take}


def test_batch_counts_taken_and_refused_lines():
    lines = make_lines(11, 48) + bad_lines()
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 48
    assert report["rejected"] == BAD
    assert report["records"] == 48
    assert sum(report["reject_reasons"].values()) == BAD


def test_row_shape_and_ranking():
    lines = make_lines(12, 260)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(SUBJECTS[0], 1, 5)
    answer = pipeline.ask(state, spec)
    assert answer["ok"] is True
    rows = answer["rows"]
    assert isinstance(rows, list)
    assert rows
    assert len(rows) <= 5
    for row in rows:
        assert set(row) == set(ROW_FIELDS)
        assert isinstance(row["kinds"], int) and not isinstance(row["kinds"], bool)
        assert isinstance(row["events"], int)
        assert row["kinds"] >= 1
        assert row["events"] >= 1
    assert [tuple(row[k] for k in ROW_FIELDS) for row in rows] == [
        tuple(row[k] for k in ROW_FIELDS) for row in reference_rows(reference, spec)
    ]
    order = [rank(row) for row in rows]
    assert order == sorted(order)


def test_floor_narrows_the_row_list():
    lines = make_lines(13, 220)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    for floor in (0, 1, 2, 3):
        spec = spec_at(SUBJECTS[1], floor, 12)
        got = pipeline.ask(state, spec)["rows"]
        assert got == reference_rows(reference, spec), floor
        assert all(row["kinds"] >= floor for row in got), floor


def test_refused_lines_stay_out_of_the_table():
    good = make_lines(14, 32)
    lines = good[:16] + bad_lines() + good[16:]
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 32
    assert report["rejected"] == BAD
    assert report["records"] == 32
    assert len(state["index"]["records"]) == 32


def test_summary_columns():
    lines = make_lines(15, 64)
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 64
    assert isinstance(report["top_pools"], list)
    assert len(report["top_pools"]) <= 3
    assert json.loads(pipeline.text(state)) == report
