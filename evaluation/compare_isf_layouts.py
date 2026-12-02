"""Measure the availability of named fields across real ISFs; this is a layout-only check."""
import argparse
import hashlib
import json
from pathlib import Path


FIELDS = ["task_struct.cred", "cred.euid", "file.f_op", "file.private_data",
          "sock.sk_filter", "sk_filter.prog", "bpf_prog.len", "bpf_prog.tag",
          "pipe_inode_info.head", "pipe_inode_info.tail", "pipe_inode_info.readers",
          "eventfd_ctx.count", "eventfd_ctx.id", "eventpoll.rdllist"]


def inspect(path):
    data = path.read_bytes()
    layout = json.loads(data)
    offsets = {}
    for key in FIELDS:
        owner, member = key.split(".")
        field = layout["user_types"].get(owner, {}).get("fields", {}).get(member)
        offsets[key] = None if field is None else field.get("offset")
    return {"source": path.parent.name, "sha256": hashlib.sha256(data).hexdigest(), "offsets": offsets}


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("files", type=Path, nargs="+")
    paths = args.parse_args().files
    unique = {}
    for path in paths:
        record = inspect(path)
        unique.setdefault(record["sha256"], record)
    rows = list(unique.values())
    fields = {}
    for key in FIELDS:
        values = [r["offsets"][key] for r in rows if r["offsets"][key] is not None]
        fields[key] = {"profiles_with_named_field": len(values), "distinct_offsets": sorted(set(values))}
    print(json.dumps({"files": len(paths), "distinct_profiles":len(rows), "fields":fields, "profiles":rows}, indent=2))


if __name__ == "__main__":
    main()
