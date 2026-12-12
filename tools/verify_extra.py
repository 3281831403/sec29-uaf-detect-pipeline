"""Extra acceptance checks mirroring the five README sections.

Run from the repository root with:  python -I tools/verify_extra.py
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from uaf import index, pipeline, query  # noqa: E402
from tools.bench import (  # noqa: E402
    BAD_SPECS,
    SUBJECTS,
    bad_lines,
    make_lines,
    make_specs,
    malformed_24,
    parse_reference,
    reference_rows,
    spec_at,
)

CODES = ("bad_shape", "bad_pool", "bad_ptr", "bad_op", "bad_seq", "bad_size")
failures = []


def check(name, condition, detail=""):
    print(("PASS " if condition else "FAIL ") + name + ("" if condition else "  " + detail))
    if not condition:
        failures.append(name)


def ref_rows(lines, spec):
    return reference_rows(parse_reference(lines), spec)


# ---- 收得住: 24 malformed lines cover all six reason codes, each >= 1 ----
state = pipeline.open_batch(malformed_24())
reasons = state["stats"]["reject_reasons"]
check("24 lines all refused", state["stats"]["rejected"] == 24 and state["stats"]["accepted"] == 0)
check(
    "six reason codes each present",
    all(reasons.get(code, 0) >= 1 for code in CODES) and sum(reasons.values()) == 24,
    str(reasons),
)

# 13 bad lines: refused, sums to 13, none enters the table
state = pipeline.open_batch(bad_lines())
report = pipeline.summary(state)
check(
    "13 bad lines refused wholesale",
    report["rejected"] == 13
    and report["accepted"] == 0
    and sum(report["reject_reasons"].values()) == 13
    and len(state["index"]["records"]) == 0,
    str(report["reject_reasons"]),
)

# ---- 越界问法: all 14 rejected, report text and payload bytes unchanged ----
lines = make_lines(22, 80) + bad_lines()
state = pipeline.open_batch(lines)
before_text = pipeline.text(state)
before_bytes = index.serialize(state["index"])
leaked = 0
for spec in BAD_SPECS:
    try:
        answer = pipeline.ask(state, spec)
        if answer.get("ok"):
            leaked += 1
    except Exception as exc:  # a raise also counts as a leak of the contract
        leaked += 1
        print("  raised on %r: %r" % (spec, exc))
check("all 14 out-of-range questions refused", leaked == 0, str(leaked))
check("report text identical after refusals", pipeline.text(state) == before_text)
check("payload bytes identical after refusals", index.serialize(state["index"]) == before_bytes)
check("no request counted for refusals", state["stats"]["requests"] == 0)
check("report has exactly 11 columns", set(pipeline.summary(state)) == {
    "accepted", "rejected", "reject_reasons", "records", "pointers", "requests",
    "served", "memo_hits", "memo_misses", "top_pools", "version",
})

# ---- 读得准: exhaustive spec cross-check on a small noisy batch ----
lines = make_lines(31, 260)
state = pipeline.open_batch(lines)
mismatch = 0
for pool in SUBJECTS:
    for floor in (0, 1, 2, 3):
        for take in (1, 2, 3, 4, 6, 12):
            spec = spec_at(pool, floor, take)
            got = pipeline.ask(state, spec)
            if not got["ok"] or got["rows"] != ref_rows(lines, spec):
                mismatch += 1
check("all 150 specs match independent reference", mismatch == 0, str(mismatch))

# floor 0 keeps pointers with zero faults
zero_floor = pipeline.ask(state, spec_at(SUBJECTS[0], 0, 12))["rows"]
ref_zero = ref_rows(lines, spec_at(SUBJECTS[0], 0, 12))
check("floor 0 includes fault-free pointers", zero_floor == ref_zero and len(zero_floor) == len(ref_zero))

# take 2 is the first two rows of take 6, for every pool and floor
head_ok = True
for pool in SUBJECTS:
    for floor in (0, 1, 2):
        six = pipeline.ask(state, spec_at(pool, floor, 6))["rows"]
        two = pipeline.ask(state, spec_at(pool, floor, 2))["rows"]
        if two != six[:2]:
            head_ok = False
check("take-2 is head of take-6", head_ok)

# ---- 答得稳: caller mutation cannot reach later answers ----
spec = spec_at(SUBJECTS[0], 1, 5)
original = pipeline.ask(state, spec)["rows"]
returned = pipeline.ask(state, spec)["rows"]
returned.clear()
if returned:
    returned[0]["ptr"] = "pffff"
again = pipeline.ask(state, spec)["rows"]
check("mutated answer does not poison the memo", again == original and again is not returned)

# capacities 0,1,2,8: same rows in any visit order, stored count never exceeds cap
cap_ok = True
for capacity in (0, 1, 2, 8):
    st = pipeline.open_batch(lines, capacity=capacity)
    specs = make_specs(41, 20)
    answers = {}
    for sp in specs:
        ans = pipeline.ask(st, sp)
        answers[(sp["pool"], sp["min_kinds"], sp["take"])] = ans["rows"]
        if len(st["memo"]._items) > capacity:
            cap_ok = False
    # shuffled visit order yields identical answers
    rng = random.Random(99)
    shuffled = specs[:]
    rng.shuffle(shuffled)
    st2 = pipeline.open_batch(lines, capacity=capacity)
    for sp in shuffled:
        if pipeline.ask(st2, sp)["rows"] != answers[(sp["pool"], sp["min_kinds"], sp["take"])]:
            cap_ok = False
check("capacities 0/1/2/8 bound storage and keep answers order-independent", cap_ok)

# repeated identical question: two passes identical row by row
st = pipeline.open_batch(lines)
specs = make_specs(31, 32)
first = [pipeline.ask(st, sp)["rows"] for sp in specs]
second = [pipeline.ask(st, sp)["rows"] for sp in specs]
check("repeated pass identical row by row", first == second)

# ---- 存得下: byte-level round trip answers six follow-ups identically ----
data = index.serialize(state["index"])
restored = index.deserialize(data)
rt_bad = 0
for sp in make_specs(33, 6):
    if query.run(restored, __import__("uaf.cache", fromlist=["Memo"]).Memo(4), sp) != ref_rows(lines, sp):
        rt_bad += 1
check("byte round-trip answers six follow-ups", rt_bad == 0, str(rt_bad))
check("serialization is deterministic bytes", index.serialize(state["index"]) == data)
check("restored records equal originals count", len(restored["records"]) == len(state["index"]["records"]))

# ---- 收得住: two passes over the same events give identical text and bytes ----
a = pipeline.open_batch(lines)
b = pipeline.open_batch(lines)
check("two runs same report text", pipeline.text(a) == pipeline.text(b))
check("two runs same payload bytes", index.serialize(a["index"]) == index.serialize(b["index"]))

# ---- replay ordering: seq ascending, ties by line order; pools separate ----
ordered = [
    "h-slab:p0001:alloc:3:64",
    "h-slab:p0001:free:1:0",
    "h-slab:p0001:read:2:0",
    "h-arena:p0001:read:2:0",
]
recs = pipeline.open_batch(ordered)["index"]["records"]
by_line = {r["id"]: r["fault"] for r in recs}
# seq 1 free first (not live) -> double_free; seq 2 read still not live -> uaf; seq 3 alloc -> clean
check(
    "replay walks seq then line order; pools are separate",
    by_line == {0: "clean", 1: "double_free", 2: "use_after_free", 3: "use_after_free"},
    str(by_line),
)

# ---- ranking tie-breaks: kinds desc, events desc, ptr asc ----
st = pipeline.open_batch(lines)
rows = pipeline.ask(st, spec_at(SUBJECTS[0], 0, 12))["rows"]
keys = [(-r["kinds"], -r["events"], r["ptr"]) for r in rows]
check("rows strictly follow (-kinds,-events,ptr)", keys == sorted(keys))

print()
if failures:
    print("%d EXTRA CHECK(S) FAILED: %s" % (len(failures), failures))
    raise SystemExit(1)
print("all extra checks passed")
