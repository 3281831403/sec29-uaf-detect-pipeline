"""Question screening and row assembly.

A question names a pool, a floor on distinct faults and a cap on rows.
Screening is strict: exactly those three keys, a pool shaped like a name, a
floor inside the documented span and a cap inside its own.  A refused question
moves nothing.

A row is one pointer of the named pool: how many distinct faults it collected
and how many events it left behind.  Pointers below the floor are dropped (a
floor of zero keeps every pointer, even one with no fault at all), the rest
come out by fault count, then by event count, then by token, and only then is
the list cut.
"""

from __future__ import annotations

import re

from . import Tally

_POOL = re.compile(r"^h-[a-z]{3,7}$")
_MIN_KINDS_MAX = 3
_TAKE_MIN, _TAKE_MAX = 1, 12
_SPEC_KEYS = frozenset(("pool", "min_kinds", "take"))


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if set(spec) != _SPEC_KEYS:
        return False, "spec_keys"
    pool = spec["pool"]
    if not isinstance(pool, str) or not _POOL.match(pool):
        return False, "spec_pool"
    floor = spec["min_kinds"]
    if not isinstance(floor, int) or isinstance(floor, bool) or not 0 <= floor <= _MIN_KINDS_MAX:
        return False, "spec_min_kinds"
    take = spec["take"]
    if not isinstance(take, int) or isinstance(take, bool) or not _TAKE_MIN <= take <= _TAKE_MAX:
        return False, "spec_take"
    return True, ""


def _rank(row):
    return (-row["kinds"], -row["events"], row["ptr"])


def run(index, memo, spec, tally=None):
    """Assemble the rows for an already screened question."""
    tally = Tally() if tally is None else tally
    pool = spec.get("pool", "")
    floor = spec.get("min_kinds", 0)
    take = spec.get("take", 0)
    key = (pool, floor, take)
    ready = memo.take(key)
    if ready is not None:
        return ready
    by_id = index["by_id"]
    rows = []
    for point, ids in index["groups"].get(pool, {}).items():
        tally.charge(1)
        kinds = set()
        events = 0
        for rid in ids:
            record = by_id[rid]
            events += 1
            if record["fault"] != "clean":
                kinds.add(record["fault"])
        if len(kinds) < floor:
            continue
        rows.append({"ptr": point, "kinds": len(kinds), "events": events})
    rows.sort(key=_rank)
    rows = rows[:take]
    memo.hold(key, rows)
    return rows
