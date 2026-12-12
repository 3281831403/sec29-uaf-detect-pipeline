"""Intake for a heap trace.

Five colon separated fields per line: pool, pointer token, operation, sequence
number and byte count.  A pool is ``h-`` and three to seven lower case letters,
a pointer token is ``p`` and four lower case hex digits, an operation is one of
the four documented ones, a sequence number is a decimal from one to nine
thousand nine hundred and ninety nine, and a byte count is a decimal.

An allocation carries one to sixty five thousand five hundred and thirty six
bytes; a release, a read and a write carry exactly ``0``.  A line is taken
whole or refused under the first rule it broke; a refused line never reaches
the table.  Each line costs one unit, each admitted event two more.
"""

from __future__ import annotations

import re

from . import OPS, Tally

_POOL = re.compile(r"^h-[a-z]{3,7}$")
_PTR = re.compile(r"^p[0-9a-f]{4}$")
_DEC = re.compile(r"^[0-9]{1,4}$")
_SIZE = re.compile(r"^[0-9]{1,5}$")


def _replay(pending):
    """Decide the fault of every admitted event.

    Events replay in ascending sequence order, ties broken by arrival (line)
    order.  The liveness token is the ``(pool, pointer)`` pair: the same token
    in two pools names two different pointers.
    """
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
    return faults


def read(lines, tally=None):
    """Split raw lines into records; returns ``(records, refused)``."""
    tally = Tally() if tally is None else tally
    pending = []
    refused = {}

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        tally.charge(1)
        parts = line.strip().split(":")
        if len(parts) != 5:
            refuse("bad_shape")
            continue
        pool, point, op, seq_text, size_text = parts
        if not _POOL.match(pool):
            refuse("bad_pool")
            continue
        if not _PTR.match(point):
            refuse("bad_ptr")
            continue
        if op not in OPS:
            refuse("bad_op")
            continue
        if not _DEC.match(seq_text):
            refuse("bad_seq")
            continue
        seq = int(seq_text)
        if seq < 1 or seq > 9999:
            refuse("bad_seq")
            continue
        if not _SIZE.match(size_text):
            refuse("bad_size")
            continue
        size = int(size_text)
        if op == "alloc":
            if size < 1 or size > 65536:
                refuse("bad_size")
                continue
        elif size_text != "0":
            refuse("bad_size")
            continue
        tally.charge(2)
        pending.append(
            {
                "id": len(pending),
                "pool": pool,
                "ptr": point,
                "op": op,
                "seq": seq,
                "size": size,
            }
        )
    faults = _replay(pending)
    for seat, record in enumerate(pending):
        record["fault"] = faults[seat]
    return pending, refused
