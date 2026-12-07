#!/usr/bin/env python3
"""split.py — large-file splitting for the Amazon Project 2 tracker.

Implements the assistant's split format (channel msg 1643, approved
msg 1644):
  * 25 MB max per part (default PART_SIZE = 25 * 1024 * 1024).
  * Manifest <name>.manifest.json: original name + total size +
    full-file SHA-256 + ordered parts with size/hash each.
  * Assemble in order, verifying EACH part hash, then the FULL hash,
    before the bytes are handed to decrypt. A bad part is re-downloaded
    alone (see `repair`); the assembled file is never written when any
    hash fails.

Layout produced by `split`:
  <out-dir>/<base>.part001, .part002, ...   (raw bytes, <= PART_SIZE each)
  <out-dir>/<base>.manifest.json            (JSON, see below)

Manifest shape:
  {
    "format": "enc-split-1",
    "original_name": "store.json.enc",
    "total_size": 12345678,
    "sha256": "<full-file sha256 hex>",
    "part_size": 26214400,
    "parts": [
      {"index": 1, "file": "store.json.enc.part001",
       "size": 26214400, "sha256": "<hex>"},
      ...
    ]
  }

Usage:
  split.py split <enc-file> <out-dir> [--part-size BYTES]
  split.py verify <manifest.json>
  split.py assemble <manifest.json> <out-file>
  split.py repair <manifest.json> <part-index> <source-dir>
             # re-copy ONE part from <source-dir> (re-download alone),
             # then re-verify it; other parts untouched
  split.py info <manifest.json>
"""
import hashlib
import json
import os
import sys

DEFAULT_PART_SIZE = 25 * 1024 * 1024


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def split_file(enc_path: str, out_dir: str, part_size: int = DEFAULT_PART_SIZE):
    if part_size <= 0:
        raise ValueError("part size must be > 0")
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.basename(enc_path)
    total = os.path.getsize(enc_path)
    full_hash = _sha256_file(enc_path)
    parts = []
    with open(enc_path, "rb") as f:
        idx = 1
        while True:
            chunk = f.read(part_size)
            if not chunk:
                break
            name = f"{base}.part{idx:03d}"
            path = os.path.join(out_dir, name)
            with open(path, "wb") as pf:
                pf.write(chunk)
            parts.append({"index": idx, "file": name, "size": len(chunk),
                          "sha256": _sha256_bytes(chunk)})
            idx += 1
    if not parts:  # empty input file: one empty part keeps the shape uniform
        name = f"{base}.part001"
        open(os.path.join(out_dir, name), "wb").close()
        parts.append({"index": 1, "file": name, "size": 0,
                      "sha256": _sha256_bytes(b"")})
    manifest = {
        "format": "enc-split-1",
        "original_name": base,
        "total_size": total,
        "sha256": full_hash,
        "part_size": part_size,
        "parts": parts,
    }
    mpath = os.path.join(out_dir, f"{base}.manifest.json")
    with open(mpath, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return manifest, mpath


def _load_manifest(mpath: str):
    with open(mpath, "r", encoding="utf-8") as f:
        m = json.load(f)
    if m.get("format") != "enc-split-1":
        raise ValueError(f"unsupported manifest format: {m.get('format')}")
    return m


def verify_manifest(mpath: str):
    """Verify every part hash + the full-file hash. Returns (ok, problems).
    Never writes anything."""
    m = _load_manifest(mpath)
    base_dir = os.path.dirname(os.path.abspath(mpath))
    problems = []
    total = 0
    h = hashlib.sha256()
    for part in sorted(m["parts"], key=lambda p: p["index"]):
        ppath = os.path.join(base_dir, part["file"])
        if not os.path.exists(ppath):
            problems.append(f"part {part['index']} MISSING: {part['file']}")
            continue
        got_size = os.path.getsize(ppath)
        if got_size != part["size"]:
            problems.append(
                f"part {part['index']} size mismatch: manifest "
                f"{part['size']} vs file {got_size}")
        got_hash = _sha256_file(ppath)
        if got_hash != part["sha256"]:
            problems.append(
                f"part {part['index']} HASH MISMATCH: manifest "
                f"{part['sha256'][:16]}... vs file {got_hash[:16]}...")
        total += got_size
        with open(ppath, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    if total != m["total_size"]:
        problems.append(
            f"total size mismatch: manifest {m['total_size']} vs parts "
            f"{total}")
    if not problems and h.hexdigest() != m["sha256"]:
        problems.append(
            f"full-file HASH MISMATCH: manifest {m['sha256'][:16]}... vs "
            f"assembled {h.hexdigest()[:16]}...")
    return (len(problems) == 0), problems, m


def assemble(mpath: str, out_path: str):
    """Assemble in order, verifying each part hash then the full hash.
    On ANY failure: abort, write NOTHING (any partial output removed),
    and report which part failed."""
    ok, problems, m = verify_manifest(mpath)
    if not ok:
        raise ValueError("assemble ABORTED: " + "; ".join(problems))
    base_dir = os.path.dirname(os.path.abspath(mpath))
    tmp = f"{out_path}.tmp-{os.getpid()}"
    try:
        with open(tmp, "wb") as out:
            for part in sorted(m["parts"], key=lambda p: p["index"]):
                with open(os.path.join(base_dir, part["file"]), "rb") as f:
                    while True:
                        chunk = f.read(1 << 20)
                        if not chunk:
                            break
                        out.write(chunk)
        # Final full-hash check on the assembled bytes before publishing.
        if _sha256_file(tmp) != m["sha256"]:
            raise ValueError("assemble ABORTED: full-file hash mismatch "
                             "after assembly")
        os.replace(tmp, out_path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return out_path


def repair(mpath: str, part_index: int, source_dir: str):
    """Re-download ONE bad part alone: copy it from <source-dir> over the
    local copy, then re-verify just that part. Other parts untouched."""
    m = _load_manifest(mpath)
    base_dir = os.path.dirname(os.path.abspath(mpath))
    part = next((p for p in m["parts"] if p["index"] == part_index), None)
    if part is None:
        raise ValueError(f"no part with index {part_index} in manifest")
    src = os.path.join(source_dir, part["file"])
    if not os.path.exists(src):
        raise ValueError(f"source part not found: {src}")
    dst = os.path.join(base_dir, part["file"])
    tmp = f"{dst}.tmp-{os.getpid()}"
    with open(src, "rb") as f_in, open(tmp, "wb") as f_out:
        while True:
            chunk = f_in.read(1 << 20)
            if not chunk:
                break
            f_out.write(chunk)
    os.replace(tmp, dst)
    got = _sha256_file(dst)
    if got != part["sha256"]:
        raise ValueError(
            f"repaired part {part_index} STILL mismatched: manifest "
            f"{part['sha256'][:16]}... vs file {got[:16]}...")
    if os.path.getsize(dst) != part["size"]:
        raise ValueError(f"repaired part {part_index} size mismatch")
    return dst


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd, args = argv[1], argv[2:]
    if cmd == "split":
        if len(args) < 2:
            print("usage: split.py split <enc-file> <out-dir> "
                  "[--part-size BYTES]")
            return 2
        part_size = DEFAULT_PART_SIZE
        rest = args[2:]
        i = 0
        while i < len(rest):
            if rest[i] == "--part-size":
                part_size = int(rest[i + 1])
                i += 2
            else:
                print(f"unknown option {rest[i]}")
                return 2
        manifest, mpath = split_file(args[0], args[1], part_size)
        print(f"OK: split {args[0]} ({manifest['total_size']} B, "
              f"sha256 {manifest['sha256'][:16]}...) into "
              f"{len(manifest['parts'])} part(s) <= {part_size} B")
        print(f"manifest: {mpath}")
        for p in manifest["parts"]:
            print(f"  part {p['index']:03d}: {p['file']} "
                  f"{p['size']} B sha256 {p['sha256'][:16]}...")
        return 0
    if cmd == "verify":
        if len(args) != 1:
            print("usage: split.py verify <manifest.json>")
            return 2
        ok, problems, m = verify_manifest(args[0])
        print(f"manifest: {args[0]} ({m['original_name']}, "
              f"{m['total_size']} B, {len(m['parts'])} part(s))")
        if ok:
            print("VERIFY: PASS — all part hashes + full hash match")
            return 0
        print("VERIFY: FAIL")
        for p in problems:
            print(f"  - {p}")
        return 1
    if cmd == "assemble":
        if len(args) != 2:
            print("usage: split.py assemble <manifest.json> <out-file>")
            return 2
        try:
            assemble(args[0], args[1])
        except ValueError as e:
            print(f"ABORT: {e}", file=sys.stderr)
            return 1
        print(f"OK: assembled {args[1]} "
              f"({os.path.getsize(args[1])} B, hashes verified)")
        return 0
    if cmd == "repair":
        if len(args) != 3:
            print("usage: split.py repair <manifest.json> <part-index> "
                  "<source-dir>")
            return 2
        try:
            dst = repair(args[0], int(args[1]), args[2])
        except ValueError as e:
            print(f"ABORT: {e}", file=sys.stderr)
            return 1
        print(f"OK: repaired part {args[1]} from {args[2]} -> {dst}")
        ok, problems, _ = verify_manifest(args[0])
        print("re-verify after repair:",
              "PASS" if ok else f"FAIL: {problems}")
        return 0 if ok else 1
    if cmd == "info":
        if len(args) != 1:
            print("usage: split.py info <manifest.json>")
            return 2
        m = _load_manifest(args[0])
        print(json.dumps(m, indent=2))
        return 0
    print(f"unknown command: {cmd}")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
