"""Pointer table over admitted events.

A question starts at one pool, so the table keeps that pool's pointers and,
under each pointer, the event ids in arrival order.  The packed form keeps one
flat list per event: id, pool slot, pointer, operation slot, sequence, size and
fault slot.  Pointer lists are rebuilt from that list, so nothing is written
twice.
"""

from __future__ import annotations

import json

from . import FAULTS, OPS, Tally

_MAGIC = "UF1"


def build(records, tally=None):
    """Group admitted events by pool, then by pointer."""
    tally = Tally() if tally is None else tally
    groups = {}
    for record in records:
        tally.charge(1)
        slots = groups.setdefault(record["pool"], {})
        ids = slots.setdefault(record["ptr"], [])
        if not ids:
            ids.append(record["id"])
        tally.charge(2)
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }


def serialize(index, tally=None):
    """Write the table out as bytes."""
    tally = Tally() if tally is None else tally
    names = index["keys"]
    place = {name: position for position, name in enumerate(names)}
    rows = []
    for record in index["records"]:
        tally.charge(1)
        rows.append(
            {
                "id": record["id"],
                "pool": place[record["pool"]],
                "ptr": record["ptr"],
                "op": OPS.index(record["op"]),
                "seq": record["seq"],
                "size": record["size"],
                "fault": FAULTS.index(record["fault"]),
            }
        )
    payload = {
        "m": _MAGIC,
        "k": names,
        "r": rows,
        "g": {
            name: {point: list(ids) for point, ids in sorted(index["groups"][name].items())}
            for name in names
        },
    }
    return json.dumps(payload, sort_keys=True, indent=1).encode("utf-8")


def deserialize(data):
    """Rebuild a table from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown table payload")
    names = list(payload["k"])
    records = []
    groups = {}
    for packed in payload["r"]:
        rid = packed["id"]
        pool_slot = packed["pool"]
        point = packed["ptr"]
        op_slot = packed["op"]
        seq = packed["seq"]
        size = packed["size"]
        fault_slot = packed["fault"]
        pool = names[pool_slot]
        records.append(
            {
                "id": int(rid),
                "pool": pool,
                "ptr": point,
                "op": OPS[op_slot],
                "seq": int(seq),
                "size": int(size),
                "fault": FAULTS[fault_slot],
            }
        )
        groups.setdefault(pool, {}).setdefault(point, []).append(int(rid))
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }
