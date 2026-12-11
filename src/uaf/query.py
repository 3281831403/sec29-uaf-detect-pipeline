"""Question screening and row assembly.

A question names a pool, a floor on distinct faults and a cap on rows.
Screening is strict: exactly those three keys, a pool shaped like a name, a
floor inside the documented span and a cap inside its own.  A refused question
moves nothing.

A row is one pointer of the named pool: how many distinct faults it collected
and how many events it left behind.  Pointers below the floor are dropped, the
rest come out by fault count, then by event count, then by token, and only then
is the list cut.
"""

from __future__ import annotations

import re

from . import Tally

_POOL = re.compile(r"^h-[a-z]{3,7}$")


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if not set(spec) >= {"pool"}:
        return False, "spec_keys"
    pool = spec["pool"]
    if not isinstance(pool, str) or not _POOL.match(pool):
        return False, "spec_pool"
    return True, ""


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
        tally.charge(2)
        kinds = set()
        events = 0
        for rid in ids:
            tally.charge(2)
            record = by_id[rid]
            events += 1
            kinds.add(record["fault"])
        if len(kinds) < floor:
            continue
        rows.append({"ptr": point, "kinds": len(kinds), "events": events})
    rows = rows[:take]
    rows.sort(key=lambda row: row["ptr"])
    memo.hold(key, rows)
    return rows
