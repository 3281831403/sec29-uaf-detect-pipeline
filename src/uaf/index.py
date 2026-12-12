"""Pointer table over admitted events.

A question starts at one pool, so the table keeps that pool's pointers and,
under each pointer, every event id in arrival order.

The packed form is a compact, self describing byte layout rather than a pretty
printed JSON document: a magic marker, the sorted pool name table, and one
fixed width record per event (id, pool slot, pointer token, operation slot,
sequence, size and fault slot).  Pointer lists are rebuilt from the records on
read back, so nothing is written twice and identical tables always produce
identical bytes.
"""

from __future__ import annotations

import struct

from . import FAULTS, OPS, Tally

_MAGIC = b"UF1"
# id(H) pool(B) ptr(5s) op(B) seq(H) size(I) fault(B) = 16 bytes per event
_RECORD = struct.Struct(">H B 5s B H I B")


def build(records, tally=None):
    """Group admitted events by pool, then by pointer."""
    tally = Tally() if tally is None else tally
    groups = {}
    for record in records:
        tally.charge(1)
        slots = groups.setdefault(record["pool"], {})
        ids = slots.setdefault(record["ptr"], [])
        ids.append(record["id"])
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
    parts = [_MAGIC, struct.pack(">H", len(names))]
    for name in names:
        encoded = name.encode("utf-8")
        parts.append(struct.pack(">B", len(encoded)))
        parts.append(encoded)
    records = index["records"]
    parts.append(struct.pack(">I", len(records)))
    for record in records:
        tally.charge(1)
        parts.append(
            _RECORD.pack(
                record["id"],
                place[record["pool"]],
                record["ptr"].encode("ascii"),
                OPS.index(record["op"]),
                record["seq"],
                record["size"],
                FAULTS.index(record["fault"]),
            )
        )
    return b"".join(parts)


def deserialize(data):
    """Rebuild a table from :func:`serialize` output."""
    if data[: len(_MAGIC)] != _MAGIC:
        raise ValueError("unknown table payload")
    offset = len(_MAGIC)
    (name_count,) = struct.unpack_from(">H", data, offset)
    offset += 2
    names = []
    for _ in range(name_count):
        (length,) = struct.unpack_from(">B", data, offset)
        offset += 1
        names.append(data[offset : offset + length].decode("utf-8"))
        offset += length
    (record_count,) = struct.unpack_from(">I", data, offset)
    offset += 4
    records = []
    groups = {}
    for _ in range(record_count):
        rid, pool_slot, point_bytes, op_slot, seq, size, fault_slot = _RECORD.unpack_from(
            data, offset
        )
        offset += _RECORD.size
        point = point_bytes.decode("ascii")
        pool = names[pool_slot]
        record = {
            "id": int(rid),
            "pool": pool,
            "ptr": point,
            "op": OPS[op_slot],
            "seq": int(seq),
            "size": int(size),
            "fault": FAULTS[fault_slot],
        }
        records.append(record)
        groups.setdefault(pool, {}).setdefault(point, []).append(record["id"])
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }
