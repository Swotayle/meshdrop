#!/usr/bin/env python3
"""M3.0a — web/sha256.js validation.

Compares the incremental JavaScript SHA-256 (web/sha256.js, driven through Node)
against Python's hashlib.sha256 for:

- NIST / known test vectors
- empty input
- a single chunk (smaller than 64 KB)
- many 64 KB chunks, including exact-block and boundary sizes

Exit code 0 = all passed.
"""

import hashlib
import subprocess
import sys
import tempfile
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHA256_JS = os.path.join(ROOT, "web", "sha256.js")
CHUNK = 65536

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


def node_sha256_file(path):
    """Run web/sha256.js under Node, feeding `path` in 64 KB chunks; return hex digest."""
    harness = (
        "const {Sha256} = require(process.argv[1]);\n"
        "const fs = require('fs');\n"
        "const sha = new Sha256();\n"
        "const stream = fs.createReadStream(process.argv[2], { highWaterMark: 65536 });\n"
        "stream.on('data', (c) => sha.update(c));\n"
        "stream.on('end', () => process.stdout.write(sha.digestHex()));\n"
        "stream.on('error', (e) => { process.stderr.write(e.message); process.exit(1); });\n"
    )
    proc = subprocess.run(
        ["node", "-e", harness, SHA256_JS, path],
        capture_output=True, text=True
    )
    if proc.returncode != 0:
        raise RuntimeError(f"node sha256 failed: {proc.stderr}")
    return proc.stdout


def node_sha256_bytes(data: bytes):
    """Hash an in-memory bytes object by writing it to a temp file."""
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data)
        tmp = f.name
    try:
        return node_sha256_file(tmp)
    finally:
        os.unlink(tmp)


def python_sha256(data: bytes):
    return hashlib.sha256(data).hexdigest()


def main():
    # 0. Node availability
    try:
        subprocess.run(["node", "-v"], capture_output=True, check=True)
    except Exception:
        check("node available", False, "Node.js not found; cannot run web/sha256.js")
        print("\n0/1 passed")
        sys.exit(1)
    check("node available", True)

    # 1. NIST / known vectors
    vectors = [
        ("empty", b""),
        ("NIST 'abc'", b"abc"),
        ("NIST long vector",
         b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        ("single small chunk", b"MeshDrop M3.0a SHA-256 incremental test"),
        ("exactly one 64 KB chunk", b"A" * CHUNK),
        ("one byte over 64 KB", b"B" * (CHUNK + 1)),
        ("two 64 KB chunks", b"C" * (2 * CHUNK)),
        ("three chunks + remainder", b"D" * (2 * CHUNK + 12345)),
        ("ten chunks boundary-ish", b"E" * (10 * CHUNK - 7)),
    ]
    for label, data in vectors:
        try:
            js = node_sha256_bytes(data)
        except Exception as e:
            check(f"sha256: {label}", False, f"node error: {e}")
            continue
        py = python_sha256(data)
        check(f"sha256: {label}", js == py, f"js={js} py={py}")

    # 2. Large pseudo-random payload (1 MB) — exercises many chunks end-to-end.
    import random
    random.seed(42)
    big = bytes(random.randrange(256) for _ in range(1024 * 1024))
    try:
        js = node_sha256_bytes(big)
    except Exception as e:
        check("sha256: 1 MB random", False, f"node error: {e}")
        js = None
    if js is not None:
        py = python_sha256(big)
        check("sha256: 1 MB random", js == py, f"js={js[:16]}... py={py[:16]}...")

    # 3. Sha256 class is exported and reusable (incremental update calls).
    try:
        harness = (
            "const {Sha256} = require(process.argv[1]);\n"
            "const s1 = new Sha256().update(Buffer.from('hel')).update(Buffer.from('lo')).digestHex();\n"
            "const s2 = new Sha256().update(Buffer.from('hello')).digestHex();\n"
            "process.stdout.write(s1 === s2 ? 'OK' : 'FAIL:' + s1 + '!=' + s2);\n"
        )
        proc = subprocess.run(["node", "-e", harness, SHA256_JS], capture_output=True, text=True)
        check("sha256: incremental reuse", proc.stdout == "OK", proc.stdout)
    except Exception as e:
        check("sha256: incremental reuse", False, str(e))

    # ---- summary
    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    if failed:
        print("FAILED: " + "; ".join(failed))
        sys.exit(1)


if __name__ == "__main__":
    main()
