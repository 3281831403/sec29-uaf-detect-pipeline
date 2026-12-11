"""Print every counted target beside its limit for this repository.

Usage, from the repository root::

    python tools/bench.py

The material is generated here, so a reading moves only when the implementation
moves.  One line per target: value, comparison, limit, verdict.  The last line
repeats the readings as JSON.
"""

from __future__ import annotations

import gc
import json
import random
import re
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uaf import Tally, cache, index, pipeline, query  # noqa: E402

CORPUS = 260
BAD = 13
QUERIES = 32
CAPACITY = 8

LARGE_CORPUS = 2600
LARGE_BAD = 130
LARGE_QUERIES = 320

ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

SUBJECTS = (
    "h-slab",
    "h-arena",
    "h-ring",
    "h-temp",
    "h-pool",
)
POINTS = tuple("p%04x" % (index * 37 % 4096) for index in range(24))
FLOORS = (0, 1, 2, 3)
TAKES = (1, 2, 3, 4, 6)
CAPACITIES = (0, 1, 2, 8)

CODES = ("bad_shape", "bad_pool", "bad_ptr", "bad_op", "bad_seq", "bad_size")
SCOPE = "pointers"
TOPS = "top_pools"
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

LIMITS = {"units": 2013, "take1": 1874, "intake": 1311, "bytes": 7049, "large": 164694, "peak": 1581967}

def parse_reference(lines):
    """Independent reading of a trace: parse, then replay in sequence order."""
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
        seq = int(seq_text)
        size = int(size_text)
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
    records = []
    for seat, item in enumerate(pending):
        records.append(
            {
                "id": seat,
                "pool": item["pool"],
                "ptr": item["ptr"],
                "op": item["op"],
                "seq": item["seq"],
                "size": item["size"],
                "fault": faults[seat],
            }
        )
    return records


def rank(row):
    return (-row["kinds"], -row["events"], row["ptr"])


def floor_ok(rows, floor):
    return all(row["kinds"] >= floor for row in rows)


def scope_of(records):
    return len({(record["pool"], record["ptr"]) for record in records})


def reference_rows(records, spec):
    """Independent answer to one question, from records only."""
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


def top_of(records):
    counts = {}
    for record in records:
        if record["fault"] == "clean":
            continue
        counts[record["pool"]] = counts.get(record["pool"], 0) + 1
    return sorted(counts, key=lambda name: (-counts[name], name))[:3]


def spec_at(pool, floor, take):
    return {"pool": pool, "min_kinds": floor, "take": take}


def make_specs(seed, n, take=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        out.append(
            spec_at(
                rng.choice(SUBJECTS),
                rng.choice(FLOORS),
                take if take is not None else rng.choice(TAKES),
            )
        )
    return out


def f1(got, want):
    got_items = {tuple(row[field] for field in ROW_FIELDS) for row in got}
    want_items = {tuple(row[field] for field in ROW_FIELDS) for row in want}
    if not want_items:
        return 1.0 if not got_items else 0.0
    if not got_items:
        return 0.0
    common = len(got_items & want_items)
    if not common:
        return 0.0
    precision = common / len(got_items)
    recall = common / len(want_items)
    return 2 * precision * recall / (precision + recall)


BAD_SPECS = [
    "not a question",
    None,
    9,
    {},
    {"pool": SUBJECTS[0], "min_kinds": 1},
    {"pool": SUBJECTS[0], "min_kinds": 1, "take": 3, "ptr": 1},
    {"pool": "", "min_kinds": 1, "take": 3},
    {"pools": SUBJECTS[0], "min_kinds": 1, "take": 3},
    {"pool": SUBJECTS[0].upper(), "min_kinds": 1, "take": 3},
    {"pool": SUBJECTS[0], "min_kinds": -1, "take": 3},
    {"pool": SUBJECTS[0], "min_kinds": 3 + 1, "take": 3},
    {"pool": SUBJECTS[0], "min_kinds": 1, "take": 0},
    {"pool": SUBJECTS[0], "min_kinds": 1, "take": 12 + 1},
    {"pool": SUBJECTS[0], "min_kinds": True, "take": 3},
]

def make_lines(seed, n):
    """Deterministic trace: a seeded mix of allocs, frees and touches."""
    rng = random.Random(seed)
    alive = {}
    dead = {}
    out = []
    used = 0
    seat = 0
    while len(out) < n:
        pool = SUBJECTS[seat] if seat < len(SUBJECTS) else rng.choice(SUBJECTS)
        seat += 1
        used += 1
        seq = used if rng.random() > 0.12 else max(1, used - rng.randint(1, 3))
        live = [point for (name, point) in alive if name == pool]
        gone = dead.setdefault(pool, [])
        roll = rng.random()
        if roll < 0.42 or not live:
            point = rng.choice(POINTS)
            size = rng.randint(1, 65536)
            out.append("%s:%s:alloc:%d:%d" % (pool, point, seq, size))
            alive[(pool, point)] = size
            if point in gone:
                gone.remove(point)
        elif roll < 0.64:
            point = live[rng.randrange(len(live))]
            out.append("%s:%s:free:%d:0" % (pool, point, seq))
            del alive[(pool, point)]
            gone.append(point)
        else:
            if gone and rng.random() < 0.55:
                point = gone[rng.randrange(len(gone))]
            elif live:
                point = live[rng.randrange(len(live))]
            else:
                point = rng.choice(POINTS)
            op = "read" if rng.random() < 0.5 else "write"
            out.append("%s:%s:%s:%d:0" % (pool, point, op, seq))
        if len(gone) > 24:
            del gone[:-24]
    return out


def bad_lines():
    """Thirteen broken events, spread over the six refusal codes."""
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


def malformed_24():
    """Twenty four broken lines spread over the same six codes."""
    return [
        "a:b:c",
        "",
        "  ",
        "h-slab:p00aa:alloc:1",
        "h-slab:p00aa:alloc:1:64:extra",
        "H-SLAB:p00aa:alloc:1:64",
        "slab:p00aa:alloc:1:64",
        "h-:p00aa:alloc:1:64",
        "h-verylongpool:p00aa:alloc:1:64",
        "h-slab:q00aa:alloc:1:64",
        "h-slab:p00AA:alloc:1:64",
        "h-slab:p00a:alloc:1:64",
        "h-slab:p00aa:malloc:1:64",
        "h-slab:p00aa:alloc:0:64",
        "h-slab:p00aa:alloc:10000:64",
        "h-slab:p00aa:alloc:\u0661:64",
        "h-slab:p00aa:alloc: 1:64",
        "h-slab:p00aa:alloc:1:0",
        "h-slab:p00aa:alloc:1:65537",
        "h-slab:p00aa:alloc:1:-4",
        "h-slab:p00aa:free:1:64",
        "h-slab:p00aa:read:1:8",
        "h-slab:p00aa:alloc:1:\u0666\u0664",
        "h-slab:p00aa:alloc:1:64.",
    ]


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = (bad_lines() * (bad // len(bad_lines()) + 1))[:bad]
    return good[:half] + noisy + good[half:]



def readings():
    out = []
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)

    tally = Tally()
    state = pipeline.open_batch(lines, capacity=CAPACITY, tally=tally)
    out.append(("intake units", tally.units, "<=", LIMITS["intake"]))
    report = pipeline.summary(state)
    out.append(("accepted lines", report["accepted"], "==", ACCEPTED))
    out.append(("rejected lines", report["rejected"], "==", BAD))
    out.append(("summary keys", len(report), "==", len(EXPECTED_FIELDS)))
    data = index.serialize(state["index"])
    out.append(("payload bytes", len(data), "<=", LIMITS["bytes"]))
    out.append(("same payload", 1 if index.serialize(state["index"]) == data else 0, "==", 1))

    asked = pipeline.open_batch(lines, capacity=CAPACITY)
    scores = []
    for spec in make_specs(31, QUERIES):
        scores.append(f1(pipeline.ask(asked, spec)["rows"], reference_rows(reference, spec)))
    out.append(("mean overlap", round(sum(scores) / len(scores), 4), ">=", 0.95))
    out.append(("question units", asked["tally"].units, "<=", LIMITS["units"]))

    tight = pipeline.open_batch(lines, capacity=CAPACITY)
    tight_scores = []
    for spec in make_specs(32, QUERIES, take=1):
        tight_scores.append(f1(pipeline.ask(tight, spec)["rows"], reference_rows(reference, spec)))
    out.append(("take1 units", tight["tally"].units, "<=", LIMITS["take1"]))
    out.append(("take1 overlap", round(sum(tight_scores) / len(tight_scores), 4), ">=", 0.95))

    warm = pipeline.open_batch(lines, capacity=CAPACITY)
    warm_specs = [
        spec_at(SUBJECTS[position % 3], FLOORS[position % len(FLOORS)], 5)
        for position in range(max(1, CAPACITY - 1))
    ]
    before = warm["tally"].units
    first = [pipeline.ask(warm, spec)["rows"] for spec in warm_specs]
    first_cost = warm["tally"].units - before
    before = warm["tally"].units
    second = [pipeline.ask(warm, spec)["rows"] for spec in warm_specs]
    second_cost = warm["tally"].units - before
    out.append(
        ("warm ratio", round(0.0 if not first_cost else second_cost / first_cost, 3), "<=", 0.05)
    )
    wrong = sum(
        1
        for spec, rows in zip(warm_specs, second)
        if rows != reference_rows(reference, spec)
    )
    out.append(("warm mismatch", wrong + (0 if first == second else 1), "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = parse_reference(large_lines)
    large = pipeline.open_batch(large_lines, capacity=CAPACITY)
    large_scores = []
    for spec in make_specs(201, LARGE_QUERIES):
        large_scores.append(
            f1(pipeline.ask(large, spec)["rows"], reference_rows(large_reference, spec))
        )
    out.append(("tenfold overlap", round(sum(large_scores) / len(large_scores), 4), ">=", 0.95))
    out.append(("tenfold units", large["tally"].units, "<=", LIMITS["large"]))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.open_batch(memory_lines, capacity=CAPACITY)
    for spec in make_specs(202, 100):
        pipeline.ask(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("tenfold peak", peak, "<=", LIMITS["peak"]))

    faulty = pipeline.open_batch(bad_lines())
    out.append(("faulty refused", pipeline.summary(faulty)["rejected"], "==", BAD))

    probe = pipeline.open_batch(make_lines(22, 80), capacity=CAPACITY)
    leaked = 0
    for spec in BAD_SPECS[:12]:
        try:
            answer = pipeline.ask(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    out.append(("invalid accepted", leaked, "==", 0))

    one = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("same summary", 1 if pipeline.text(one) == pipeline.text(two) else 0, "==", 1))

    restored = index.deserialize(data)
    mismatch = 0
    for spec in make_specs(33, 6):
        if query.run(restored, cache.Memo(4), spec) != reference_rows(reference, spec):
            mismatch += 1
    out.append(("roundtrip mismatch", mismatch, "==", 0))
    return out


def main():
    print("%-22s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    try:
        measured = readings()
    except Exception as exc:  # pragma: no cover - a shipped build may raise
        print("measurement failed: %r" % (exc,))
        return 1
    metrics = {}
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        metrics[name] = value
        print("%-22s %14s   %-12s %s" % (name, value, op + " " + str(limit), "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())

