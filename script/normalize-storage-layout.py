#!/usr/bin/env python3
"""Normalize `forge inspect ... storageLayout --json` into a stable golden.

Reads the raw forge JSON on stdin, writes the normalized form on stdout.

Two things this fixes, both of which made the golden diff untrustworthy:

1. `astId` renumbers on ANY source edit (a new import, a new function, a moved
   declaration), so the raw layout diffs even when not one slot moved. That
   trains an operator to run `make storage-layout` reflexively, which is exactly
   how a real slot move gets regenerated away. AST ids carry no storage meaning,
   so they are dropped. They also appear INSIDE type strings
   (`t_struct(IssuerRecord)2412_storage`) and are stripped there too.

   The array length in `t_array(t_uint256)50_storage` is NOT an AST id and is
   NOT stripped: a 50-slot gap and a 49-slot gap are very different things.

2. The old golden captured only the `storage` array and threw the `types` map
   away. That map holds each struct's member layout, so growing or reordering a
   field inside a struct that is only ever reached through a mapping changed
   nothing in `storage` (still one mapping at slot 0) while relocating every
   field in every stored record. Both halves are captured now.
"""

import json
import re
import sys

# AST ids are appended to the referenced-type name for these type constructors.
# `t_array(...)N_storage` is deliberately absent: there, N is the array length.
_AST_SUFFIXED = re.compile(r"(t_(?:struct|enum|contract|userDefinedValueType)\([^)]*\))\d+")


def strip_ast_ids(type_name: str) -> str:
    return _AST_SUFFIXED.sub(r"\1", type_name)


def normalize_entry(entry: dict) -> dict:
    """One storage slot, or one struct member. Same shape for both."""
    return {
        # `contract` is kept: it is stable across edits, and it says which
        # contract in the inheritance chain declared the slot.
        "contract": entry["contract"],
        "label": entry["label"],
        "offset": entry["offset"],
        "slot": entry["slot"],
        "type": strip_ast_ids(entry["type"]),
    }


def normalize_type(descriptor: dict) -> dict:
    out = {
        "encoding": descriptor["encoding"],
        "label": strip_ast_ids(descriptor["label"]),
        "numberOfBytes": descriptor["numberOfBytes"],
    }
    # Only present on structs.
    if "members" in descriptor:
        out["members"] = [normalize_entry(m) for m in descriptor["members"]]
    # Present on mappings and arrays; both are type-name references.
    for key in ("key", "value", "base"):
        if key in descriptor:
            out[key] = strip_ast_ids(descriptor[key])
    return out


def main() -> None:
    raw = json.load(sys.stdin)
    normalized = {
        "storage": [normalize_entry(e) for e in raw.get("storage", [])],
        "types": {
            strip_ast_ids(name): normalize_type(descriptor)
            for name, descriptor in (raw.get("types") or {}).items()
        },
    }
    # sort_keys makes the `types` map order-independent; the `storage` array
    # stays in declaration order, which is the thing we are guarding.
    print(json.dumps(normalized, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
