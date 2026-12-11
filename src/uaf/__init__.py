"""Heap traces from an instrumented runtime.

Stages exchange plain dicts; these shapes are the frozen contract:

    Record = {"id": int, "pool": str, "ptr": str, "op": str, "seq": int,
              "size": int, "fault": str}
    Row    = {"ptr": str, "kinds": int, "events": int}
    Spec   = {"pool": str, "min_kinds": int, "take": int}

One line is one heap event: the pool it happened in, the pointer token, the
operation, the sequence number the runtime stamped on it and the byte count.
The four operations are ``alloc``, ``free``, ``read`` and ``write``.  Only an
allocation carries a byte count; the other three carry ``0``.

A trace is replayed per pool and per pointer.  Sequence numbers need not rise
with the line order and may repeat; the replay walks the smallest sequence
first and breaks ties by line order.  An allocation of a live pointer is
``double_alloc``, a release of a pointer that is not live is ``double_free``,
and a read or a write of a pointer that is not live is ``use_after_free``;
everything else is ``clean``.  Pools are separate: the same pointer token in
two pools is two different pointers.

A row is one pointer of one pool: how many distinct faults it collected and how
many events it left behind.

Every stage charges abstract work units for what it touches; a caller may hand
in a :class:`Tally`, otherwise the stage keeps a throw-away counter.
"""

from __future__ import annotations

__all__ = ["Tally", "OPS", "FAULTS", "__version__"]

__version__ = "1"

OPS = ("alloc", "free", "read", "write")
FAULTS = ("clean", "double_free", "use_after_free", "double_alloc")


class Tally:
    """Counts abstract work units charged by the stages that touch an event."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def charge(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Tally(units=%d)" % self.units
