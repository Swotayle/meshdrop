# M1 DoD verification script.
# Usage: venv\Scripts\python.exe tests\verify_m1.py
# Requires the MeshDrop server running on 127.0.0.1:8765 (default PAIR_TTL_SECONDS).
# Exit code 0 = all tests passed.

import base64
import hashlib
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request

HOST = os.environ.get("MD_HOST", "127.0.0.1")
PORT = int(os.environ.get("MD_PORT", "8765"))
BASE = f"http://{HOST}:{PORT}"

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


def http(method, path, body=None, expect=None):
    url = BASE + path
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read().decode()
            status = r.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        status = e.code
    try:
        parsed = json.loads(raw)
    except Exception:
        parsed = raw
    return status, parsed


def ws_client():
    """Minimal RFC6455 client over a raw socket (no extra packages)."""
    s = socket.create_connection((HOST, PORT), timeout=10)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET /ws HTTP/1.1\r\nHost: {HOST}:{PORT}\r\n"
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    s.sendall(req.encode())
    # read response head
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(1)
        if not chunk:
            raise RuntimeError("handshake closed")
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    assert b"101" in head.split(b"\r\n")[0], head
    return s, rest


def ws_send(s, obj):
    payload = json.dumps(obj).encode()
    mask = os.urandom(4)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    n = len(payload)
    frame = bytearray([0x81])
    if n < 126:
        frame.append(0x80 | n)
    elif n < 65536:
        frame.append(0x80 | 126)
        frame += n.to_bytes(2, "big")
    else:
        frame.append(0x80 | 127)
        frame += n.to_bytes(8, "big")
    frame += mask + masked
    s.sendall(bytes(frame))


def _read_exact(s, n, buf):
    while len(buf) < n:
        chunk = s.recv(4096)
        if not chunk:
            raise RuntimeError("connection closed")
        buf += chunk
    return buf[:n], buf[n:]


def ws_recv(s, buf, timeout=5.0):
    """Return (opcode, payload, leftover_buf) or (None, None, buf) on timeout."""
    s.settimeout(timeout)
    try:
        hdr, buf = _read_exact(s, 2, buf)
        opcode = hdr[0] & 0x0F
        masked = bool(hdr[1] & 0x80)
        length = hdr[1] & 0x7F
        if length == 126:
            ext, buf = _read_exact(s, 2, buf)
            length = int.from_bytes(ext, "big")
        elif length == 127:
            ext, buf = _read_exact(s, 8, buf)
            length = int.from_bytes(ext, "big")
        mask = b""
        if masked:
            mask, buf = _read_exact(s, 4, buf)
        data, buf = _read_exact(s, length, buf)
        if masked:
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        return opcode, data, buf
    except socket.timeout:
        return None, None, buf


def frames_of(buf):
    """Decode all complete frames in buf -> (list of (opcode, payload), remaining_buf)."""
    out = []
    while len(buf) >= 2:
        opcode = buf[0] & 0x0F
        length = buf[1] & 0x7F
        off = 2
        if length == 126:
            if len(buf) < off + 2:
                break
            length = int.from_bytes(buf[off : off + 2], "big")
            off += 2
        elif length == 127:
            if len(buf) < off + 8:
                break
            length = int.from_bytes(buf[off : off + 8], "big")
            off += 8
        if len(buf) < off + length:
            break
        data = buf[off : off + length]
        out.append((opcode, data))
        buf = buf[off + length :]
    return out, buf


_pending: dict = {}  # socket id -> list of non-matching frames awaiting replay


def wait_frame(s, buf, want_type, timeout=5.0):
    """Wait for a text frame whose JSON 'type' == want_type.

    Returns (msg, buf). Non-matching frames are queued per-socket and
    replayed by later calls, so no frame is ever lost.
    """
    queue = _pending.setdefault(id(s), [])
    deadline = time.time() + timeout
    while True:
        if queue:
            msg = queue.pop(0)
            if msg.get("type") == want_type:
                return msg, buf
            continue
        remaining = deadline - time.time()
        if remaining <= 0:
            return None, buf
        opcode, data, buf = ws_recv(s, buf, timeout=min(0.5, remaining))
        if opcode is None:
            continue  # recv timeout; re-check deadline/queue
        if opcode == 0x8:  # close
            return {"type": "__closed__"}, buf
        if opcode == 0x1:
            msg = json.loads(data.decode())
            if msg.get("type") == want_type:
                return msg, buf
            queue.append(msg)


def wait_closed(s, buf, timeout=3.0):
    """Read until the server closes the socket. Returns True if a close frame arrived."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        opcode, data, buf = ws_recv(s, buf, timeout=max(0.1, deadline - time.time()))
        if opcode is None:
            return False
        if opcode == 0x8:
            return True
    return False


def main():
    # --- 0. hygiene: /health, /favicon.ico ---
    st, body = http("GET", "/health")
    check("GET /health -> 200 ok", st == 200 and body.get("status") == "ok", json.dumps(body))
    req = urllib.request.Request(BASE + "/favicon.ico")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            check("GET /favicon.ico -> 200 (no 404)", r.status == 200)
    except urllib.error.HTTPError as e:
        check("GET /favicon.ico -> 200 (no 404)", False, f"status={e.code}")

    # --- 1. token pairing flow (QR path) ---
    st, body = http("POST", "/api/pair/new")
    ok = st == 200 and "token" in body and "code" in body
    check("POST /api/pair/new -> 200 token+code", ok, json.dumps(body))
    token, code = body.get("token"), body.get("code")
    dev_id = "11111111-2222-4333-8444-555555555555"

    # phone WS connects first (so pair_ok can be delivered)
    phone, buf = ws_client()
    ws_send(phone, {"type": "hello", "device_id": dev_id, "name": "Telefon-Test"})
    welcome, buf = wait_frame(phone, buf, "welcome")
    check("WS hello -> welcome", welcome is not None, json.dumps(welcome) if welcome else "none")

    st, body = http("POST", "/api/pair/redeem", {"token": token, "name": "Telefon-Test", "device_id": dev_id})
    ok = st == 201 and body.get("status") == "paired"
    check("redeem token -> 201", ok, json.dumps(body))
    pair_ok, buf = wait_frame(phone, buf, "pair_ok")
    check("phone receives pair_ok frame", pair_ok is not None, json.dumps(pair_ok) if pair_ok else "none")

    st, body = http("GET", "/api/devices")
    ids = [d["id"] for d in body.get("devices", [])] if isinstance(body, dict) else []
    check("device appears in GET /api/devices", dev_id in ids, json.dumps(body))
    online = any(d["id"] == dev_id and d.get("online") for d in body.get("devices", [])) if isinstance(body, dict) else False
    check("device online flag true while connected", online)

    # --- presence: disconnect -> offline (polled, also verifies phone-side badge path) ---
    phone.close()
    deadline = time.time() + 5
    d = None
    while time.time() < deadline:
        st, body = http("GET", "/api/devices")
        d = next((x for x in body.get("devices", []) if x["id"] == dev_id), None) if isinstance(body, dict) else None
        if d and not d.get("online"):
            break
        time.sleep(0.3)
    check("after WS close device offline", d is not None and not d.get("online"), json.dumps(d) if d else "missing")

    # --- presence broadcast received by a connected client ---
    observer, obs_buf = ws_client()
    ws_send(observer, {"type": "hello", "device_id": "99999999-9999-4999-8999-999999999999", "name": "Gozlemci"})
    wait_frame(observer, obs_buf, "welcome")
    # trigger a presence broadcast: pair a throwaway device via code
    st, body = http("POST", "/api/pair/new")
    http("POST", "/api/pair/redeem", {"code": body["code"], "name": "Gozlemci-Cihaz", "device_id": "88888888-8888-4888-8888-888888888888"})
    pres, obs_buf = wait_frame(observer, obs_buf, "presence", timeout=5)
    check("connected client receives presence broadcast", pres is not None and pres.get("type") == "presence",
          json.dumps(pres)[:150] if pres else "none")
    observer.close()
    http("DELETE", "/api/devices/88888888-8888-4888-8888-888888888888")

    # --- 2. 6-digit code flow ---
    st, body = http("POST", "/api/pair/new")
    code2 = body.get("code")
    dev_id2 = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    phone2, buf2 = ws_client()
    ws_send(phone2, {"type": "hello", "device_id": dev_id2, "name": "Telefon-2"})
    wait_frame(phone2, buf2, "welcome")
    st, body = http("POST", "/api/pair/redeem", {"code": code2, "name": "Telefon-2", "device_id": dev_id2})
    check("redeem 6-digit code -> 201", st == 201 and body.get("status") == "paired", json.dumps(body))
    st, body = http("GET", "/api/devices")
    ids = [d["id"] for d in body.get("devices", [])] if isinstance(body, dict) else []
    check("code-paired device in list", dev_id2 in ids)
    phone2.close()

    # --- 3a. token reuse -> 410 token_used ---
    st, body = http("POST", "/api/pair/redeem", {"token": token, "name": "X", "device_id": dev_id})
    check("token reuse -> 410 token_used", st == 410 and body.get("error") == "token_used", f"status={st} body={json.dumps(body)}")

    # --- 3b. rate limit: 5 wrong codes -> 429 ---
    statuses = []
    for i in range(6):
        st, body = http("POST", "/api/pair/redeem", {"code": "000000", "name": "X", "device_id": "cccccccc-4ccc-4ccc-8ccc-cccccccccccc"})
        statuses.append(st)
    check("6 wrong codes -> first 5 rejected, 6th 429", all(s in (400, 429) for s in statuses[:5]) and statuses[5] == 429, f"statuses={statuses}")

    # --- 4. remove device -> list + WS kick ---
    phone3, buf3 = ws_client()
    dev_id3 = "dddddddd-4ddd-4ddd-8ddd-dddddddddddd"
    ws_send(phone3, {"type": "hello", "device_id": dev_id3, "name": "Telefon-3"})
    wait_frame(phone3, buf3, "welcome")
    # pair it via a fresh token
    st, body = http("POST", "/api/pair/new")
    http("POST", "/api/pair/redeem", {"token": body["token"], "name": "Telefon-3", "device_id": dev_id3})
    st, body = http("DELETE", f"/api/devices/{dev_id3}")
    check("DELETE /api/devices/{id} -> 200", st == 200, json.dumps(body))
    st, body = http("GET", "/api/devices")
    ids = [d["id"] for d in body.get("devices", [])] if isinstance(body, dict) else []
    check("removed device gone from list", dev_id3 not in ids)
    removed, buf3 = wait_frame(phone3, buf3, "removed", timeout=5)
    check("WS client receives removed frame", removed is not None and removed.get("type") == "removed",
          json.dumps(removed) if removed else "none")
    # socket should get closed by server (code 4001)
    closed = wait_closed(phone3, buf3, timeout=3)
    check("WS connection closed after kick", closed)
    try:
        phone3.close()
    except Exception:
        pass

    # --- summary ---
    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    if failed:
        print("FAILED: " + "; ".join(failed))
        sys.exit(1)


if __name__ == "__main__":
    main()