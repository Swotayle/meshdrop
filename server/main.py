import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.request
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from server import crypto, db, pairing, transcode
from server.hub import Connection, hub

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
DOWNLOADS_DIR = Path(__file__).resolve().parent.parent / "downloads"
PARTIAL_DIR = DOWNLOADS_DIR / ".partial"
MAX_TRANSFER_BYTES = int(os.environ.get("MESHDROP_MAX_TRANSFER_BYTES", str(2 * 1024 * 1024 * 1024)))
M4_RELAY_TYPES = (
    "offer",
    "accept",
    "reject",
    "chunk",
    "complete",
    "abort",
    "file_ack",
    "file_resume",
    "file_resume_info",
)


def emit_transfer_event(
    event: str,
    transfer_id: str,
    file_name: str,
    size_bytes: int,
    sha256_verified: bool,
) -> None:
    """Log a transfer event or POST it asynchronously to an optional webhook."""
    if event not in ("transfer.completed", "transfer.failed"):
        raise ValueError(f"unsupported transfer event: {event}")

    payload = {
        "event": event,
        "transfer_id": str(transfer_id),
        "file_name": str(file_name or "unknown"),
        "size_bytes": max(0, int(size_bytes or 0)),
        "sha256_verified": bool(sha256_verified),
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    webhook_url = os.environ.get("MESHDROP_EVENT_WEBHOOK_URL", "").strip()
    if not webhook_url:
        print(body.decode("utf-8"), flush=True)
        return

    headers = {"Content-Type": "application/json"}
    secret = os.environ.get("MESHDROP_EVENT_WEBHOOK_SECRET", "")
    if secret:
        signature = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers["X-MeshDrop-Signature"] = f"sha256={signature}"

    def post_event() -> None:
        try:
            request = urllib.request.Request(webhook_url, data=body, headers=headers, method="POST")
            with urllib.request.urlopen(request, timeout=2):
                pass
        except Exception as exc:
            print(
                f"[transfer-event] webhook failed transfer_id={payload['transfer_id']} "
                f"error={type(exc).__name__}: {exc}",
                flush=True,
            )

    try:
        threading.Thread(target=post_event, name="meshdrop-transfer-event", daemon=True).start()
    except Exception as exc:
        print(
            f"[transfer-event] webhook dispatch failed transfer_id={payload['transfer_id']} "
            f"error={type(exc).__name__}: {exc}",
            flush=True,
        )
PROTOCOL_NAME = b"Noise_XX_25519_ChaChaPoly_SHA256"

# Canonical handshake phase enum (M2.1)
# Phases: init → key_exchange → sas_pending → tofu_pending (optional) → confirmed → secure
PHASE_INIT = "init"
PHASE_KEY_EXCHANGE = "key_exchange"
PHASE_SAS_PENDING = "sas_pending"
PHASE_TOFU_PENDING = "tofu_pending"
PHASE_CONFIRMED = "confirmed"
PHASE_SECURE = "secure"


def get_lan_ip() -> str:
    """Return the primary LAN IPv4 address (8.8.8.8 probe, no real traffic sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def get_server_port() -> int:
    """Resolve listening port from uvicorn CLI --port, PORT env, or default 8765."""
    args = sys.argv[1:]
    for i, arg in enumerate(args):
        if arg == "--port" and i + 1 < len(args):
            try:
                return int(args[i + 1])
            except ValueError:
                pass
        elif arg.startswith("--port="):
            try:
                return int(arg.split("=", 1)[1])
            except ValueError:
                pass
    try:
        return int(os.environ.get("PORT", "8765"))
    except ValueError:
        return 8765


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    ip = get_lan_ip()
    port = get_server_port()
    app.state.lan_ip = ip
    app.state.port = port
    app.state.current_pairing = pairing.create_pairing()
    # Server static keypair for Noise_XX
    app.state.server_static_priv, app.state.server_static_pub = crypto.generate_keypair()
    print("=" * 52)
    print("  MeshDrop M2")
    print(f"  LAN IP   : {ip}")
    print(f"  Web/API  : http://{ip}:{port}")
    print(f"  Pair     : http://{ip}:{port}/pair")
    print("=" * 52)
    yield
    print("Sunucu kapatıldı.")


app = FastAPI(title="MeshDrop", lifespan=lifespan)

NO_STORE_PATHS = {"/pair", "/pair.js", "/app.js"}


@app.middleware("http")
async def no_store_static(request: Request, call_next) -> Response:
    response = await call_next(request)
    path = request.url.path
    if path in NO_STORE_PATHS or path.startswith("/vendor/"):
        response.headers["Cache-Control"] = "no-store"
    return response

FAVICON_SVG = (
    b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    b'<rect width="32" height="32" rx="6" fill="#0f1115"/>'
    b'<circle cx="16" cy="16" r="9" fill="none" stroke="#22c55e" stroke-width="3"/>'
    b"</svg>"
)


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    return Response(content=FAVICON_SVG, media_type="image/svg+xml")


@app.get("/pair", include_in_schema=False)
async def pair_page() -> Response:
    """QR hedefi: /pair#<token> → web/pair.html.

    StaticFiles(html=True) uzantısız yolu çözmediği için (web/pair yok → 404),
    mount'tan ÖNCE bu route ile servis edilir.
    """
    return FileResponse(WEB_DIR / "pair.html", media_type="text/html")


@app.get("/health")
def health() -> JSONResponse:
    return JSONResponse(
        {
            "status": "ok",
            "milestone": "M2",
            "lan_ip": app.state.lan_ip,
            "port": app.state.port,
        }
    )


# ---------------------------------------------------------------- Noise handshake state


@dataclass
class HandshakeState:
    """Tracks Noise_XX handshake progress for one WebSocket connection."""

    device_id: str
    server_eph_priv: bytes = field(default_factory=lambda: b"")
    server_eph_pub: bytes = field(default_factory=lambda: b"")
    client_eph_pub: Optional[bytes] = None
    client_static_pub: Optional[bytes] = None
    dh1: Optional[bytes] = None
    dh2: Optional[bytes] = None
    dh3: Optional[bytes] = None
    transcript_hash: Optional[bytes] = None
    sas_code: Optional[str] = None
    send_key: Optional[bytes] = None  # Server encrypts with this
    recv_key: Optional[bytes] = None  # Server decrypts with this
    send_nonce_counter: int = 0
    recv_nonce_counter: int = 0
    phase: str = PHASE_INIT


# Map device_id -> HandshakeState
_handshakes: dict[str, HandshakeState] = {}

# In-memory transfer registry (M3.0b): transfer_id -> {transfer_id, file_name, file_size, status, from_device_id, to_device_id, ts}
_transfers: dict[str, dict] = {}


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


# ---------------------------------------------------------------- pairing API


@app.post("/api/pair/new")
def pair_new(request: Request) -> JSONResponse:
    """PC panel: create a fresh pairing (token + code + TTL)."""
    p = pairing.create_pairing()
    app.state.current_pairing = p
    return JSONResponse(
        {
            "token": p["token"],
            "code": p["code"],
            "ttl_seconds": pairing.TTL_SECONDS,
            "expires_at": p["expires_at"],
            "url": f"http://{app.state.lan_ip}:{request.url.port or app.state.port}/pair#{p['token']}",
        }
    )


@app.post("/api/pair/redeem")
async def pair_redeem(request: Request) -> JSONResponse:
    """Phone redeems a token (QR) or a 6-digit code (fallback).

    201 pair_ok | 410 token_used/token_expired/revoked | 429 rate_limited | 400 invalid
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)

    token = (body.get("token") or "").strip()
    code = (body.get("code") or "").strip()
    name = (body.get("name") or "").strip()
    device_id = (body.get("device_id") or "").strip()

    if not device_id or not name:
        return JSONResponse({"error": "missing_fields"}, status_code=400)

    # Rate limit only applies to code (brute-force) attempts.
    if code and not token:
        ip = request.client.host if request.client else "?"
        if not pairing.check_rate_limit(ip):
            return JSONResponse({"error": "rate_limited"}, status_code=429)
        pairing.record_attempt(ip)

    row = db.get_pairing_by_token(token) if token else (
        db.get_pairing_by_code(code) if code else None
    )
    if row is None:
        return JSONResponse({"error": "invalid_code"}, status_code=400)

    now = time.time()
    if row["used"]:
        return JSONResponse({"error": "token_used"}, status_code=410)
    if row["revoked"]:
        return JSONResponse({"error": "revoked"}, status_code=410)
    if now > row["expires_at"]:
        return JSONResponse({"error": "token_expired"}, status_code=410)

    # Success: mark used, register device, notify hub.
    db.mark_pairing_used(row["token"], device_id)
    db.upsert_device(device_id, name)
    if code and not token:
        pairing.clear_attempts(ip_of(request))

    # Tell the (possibly already connected) phone it is paired, refresh hub state.
    conn = hub.find_by_device(device_id)
    if conn:
        await conn.send(
            {"type": "pair_ok", "device_id": device_id, "name": name}
        )
    await hub.broadcast(_presence_payload())
    print(f"[pair] eşleşti: {name} ({device_id}) via {'token' if token else 'code'}")

    return JSONResponse(
        {
            "status": "paired",
            "device_id": device_id,
            "name": name,
            "devices": _devices_with_online(),
        },
        status_code=201,
    )


def _devices_with_online() -> list[dict]:
    online = hub.online_device_ids()
    devices = db.list_devices()
    seen_ids = set()
    for d in devices:
        d["online"] = d["id"] in online
        seen_ids.add(d["id"])
    # Include currently connected hub peers (e.g., PC Panel) not stored in paired DB.
    for od in hub.online_devices():
        if od["id"] not in seen_ids:
            devices.append(
                {
                    "id": od["id"],
                    "name": od["name"] or "Cihaz",
                    "paired_at": None,
                    "online": True,
                }
            )
    return devices


def _presence_payload() -> dict:
    online = hub.online_device_ids()
    return {"type": "presence", "online": sorted(online), "devices": _devices_with_online()}


def ip_of(request: Request) -> str:
    return request.client.host if request.client else "?"


@app.get("/api/devices")
def api_devices() -> JSONResponse:
    return JSONResponse({"devices": _devices_with_online(), "online": sorted(hub.online_device_ids())})


@app.get("/api/files")
def api_files() -> JSONResponse:
    """List in-memory transfer records (M3.0b)."""
    transfers = list(_transfers.values())
    return JSONResponse({"transfers": transfers})


@app.post("/api/files/init")
async def api_files_init(request: Request) -> JSONResponse:
    """Create a transfer record (M3.0b). Body: {file_name, file_size, from_device_id, to_device_id}."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)
    file_name = (body.get("file_name") or "").strip()
    file_size = body.get("file_size")
    from_device_id = (body.get("from_device_id") or "").strip()
    to_device_id = (body.get("to_device_id") or "").strip()
    if not file_name or file_size is None or not from_device_id or not to_device_id:
        return JSONResponse({"error": "missing_fields"}, status_code=400)
    transfer_id = str(uuid.uuid4())
    _transfers[transfer_id] = {
        "transfer_id": transfer_id,
        "file_name": file_name,
        "file_size": int(file_size),
        "status": "offered",
        "from_device_id": from_device_id,
        "to_device_id": to_device_id,
        "ts": time.time(),
    }
    return JSONResponse(
        {"transfer_id": transfer_id, "status": "offered"},
        status_code=201,
    )


@app.get("/api/files/{transfer_id}")
def api_files_get(transfer_id: str) -> JSONResponse:
    """Get a single transfer record (M3.0b)."""
    t = _transfers.get(transfer_id)
    if t is None:
        return JSONResponse({"error": "not_found"}, status_code=404)
    return JSONResponse(t)


@app.delete("/api/devices/{device_id}")
async def api_device_delete(device_id: str) -> JSONResponse:
    ok = db.delete_device(device_id)
    if not ok:
        return JSONResponse({"error": "not_found"}, status_code=404)
    db.revoke_pairings_for_device(device_id)
    await hub.kick_device(device_id, reason="removed")
    await hub.broadcast(_presence_payload())
    print(f"[device] kaldırıldı: {device_id}")
    return JSONResponse({"status": "deleted", "device_id": device_id})


@app.post("/api/pair/confirm")
async def pair_confirm(request: Request) -> JSONResponse:
    """Confirm SAS code match and pin device public key (TOFU).

    Body: {"device_id": "...", "sas_code": "...", "accept_tofu_change": bool (optional)}
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)

    device_id = (body.get("device_id") or "").strip()
    sas_code = (body.get("code") or body.get("sas_code") or "").strip()
    accept_tofu_change = body.get("accept_tofu_change", False)

    if not device_id or not sas_code:
        return JSONResponse({"error": "missing_fields"}, status_code=400)

    if device_id not in _handshakes:
        return JSONResponse({"error": "no_handshake_state"}, status_code=400)

    state = _handshakes[device_id]

    # Verify SAS code matches
    if state.sas_code != sas_code:
        return JSONResponse({"error": "sas_mismatch"}, status_code=400)

    # If TOFU mismatch was pending, check if user accepted the change
    if state.phase == "tofu_pending":
        if not accept_tofu_change:
            # User rejected — close connection with 4002
            conn = hub.find_by_device(device_id)
            if conn:
                await conn.send({"type": "tofu_rejected"})
                await hub.kick_device(device_id, reason="tofu_rejected")
            return JSONResponse({"error": "tofu_rejected"}, status_code=400)

        # User accepted — update the pinned key
        client_static_b64_str = b64e(state.client_static_pub)
        db.set_device_public_key(device_id, client_static_b64_str)
        print(f"[tofu] key updated: {device_id}")

    # Mark handshake as confirmed
    state.phase = PHASE_CONFIRMED

    # Notify the client via WS
    conn = hub.find_by_device(device_id)
    if conn:
        await conn.send({"type": "handshake_complete", "device_id": device_id})

    await hub.broadcast(_presence_payload())
    print(f"[noise] handshake complete: {device_id}")
    return JSONResponse({"status": "confirmed", "device_id": device_id})


# ---------------------------------------------------------------- Noise handshake handlers


async def handle_key_exchange(conn: Connection, msg: dict) -> None:
    """Handle client key_exchange message: compute DH, derive SAS, send sas_confirm."""
    device_id = conn.device_id
    if not device_id:
        await conn.send({"type": "error", "error": "not_hello_first"})
        return

    # Get or create handshake state
    if device_id not in _handshakes:
        _handshakes[device_id] = HandshakeState(device_id=device_id)
    state = _handshakes[device_id]
    # Reset nonce counters on a fresh handshake so reconnects never desync.
    state.send_nonce_counter = 0
    state.recv_nonce_counter = 0

    # Generate server ephemeral keypair
    state.server_eph_priv, state.server_eph_pub = crypto.generate_keypair()

    # Receive client ephemeral pubkey
    client_eph_b64 = msg.get("client_eph_pub")
    if not client_eph_b64:
        await conn.send({"type": "error", "error": "missing_client_eph_pub"})
        return
    state.client_eph_pub = b64d(client_eph_b64)

    # Compute DH1 (ephemeral-ephemeral)
    state.dh1 = crypto.dh(state.server_eph_priv, state.client_eph_pub)

    # Send server ephemeral pubkey to client
    await conn.send(
        {
            "type": "key_exchange_response",
            "server_eph_pub": b64e(state.server_eph_pub),
        }
    )

    # Wait for client static pubkey (will come in next message or via /api/pair/confirm)
    # For now, we'll compute SAS when we have all DH values
    state.phase = "key_exchange"
    print(f"[noise] key_exchange: {device_id} (dh1 computed)")


async def handle_sas_confirm(conn: Connection, msg: dict) -> None:
    """Handle client SAS confirmation: verify TOFU, pin public key."""
    device_id = conn.device_id
    if not device_id:
        await conn.send({"type": "error", "error": "not_hello_first"})
        return

    if device_id not in _handshakes:
        await conn.send({"type": "error", "error": "no_handshake_state"})
        return

    state = _handshakes[device_id]

    # Receive client static pubkey
    client_static_b64 = msg.get("client_static_pub")
    if not client_static_b64:
        await conn.send({"type": "error", "error": "missing_client_static_pub"})
        return
    state.client_static_pub = b64d(client_static_b64)

    # Compute DH2 (client_static - server_eph) and DH3 (client_static - server_static)
    # Note: We need server's static key from app state
    app = conn.websocket.app
    server_static_priv = app.state.server_static_priv
    server_static_pub = app.state.server_static_pub

    state.dh2 = crypto.dh(server_static_priv, state.client_eph_pub)
    state.dh3 = crypto.dh(server_static_priv, state.client_static_pub)

    # Compute transcript hash and SAS
    state.transcript_hash = crypto.compute_handshake_hash(
        PROTOCOL_NAME,
        state.client_eph_pub,
        state.server_eph_pub,
        server_static_pub,
        state.client_static_pub,
    )
    state.sas_code = crypto.derive_sas(state.transcript_hash)
    send_key, recv_key = crypto.derive_split_keys(state.transcript_hash)
    state.send_key = recv_key
    state.recv_key = send_key
    send_input = state.transcript_hash + b"send"
    recv_input = state.transcript_hash + b"recv"
    print(
        "[SPLIT-RX] "
        f"ck=none "
        f"h={state.transcript_hash.hex()} "
        f"send_input={send_input.hex()} "
        f"recv_input={recv_input.hex()} "
        f"k1(send_key)={state.send_key.hex()} "
        f"k2(recv_key)={state.recv_key.hex()}"
    )

    # TOFU check: does this device already have a pinned public key?
    existing_device = db.get_device(device_id)
    client_static_b64_str = b64e(state.client_static_pub)

    if existing_device and existing_device.get("public_key"):
        # Device already has a pinned key — check if it matches
        if existing_device["public_key"] != client_static_b64_str:
            # TOFU mismatch! Send warning and require explicit confirmation
            await conn.send(
                {
                    "type": "tofu_mismatch",
                    "message": "Bu cihaz daha önce farklı bir key ile eşleşmiş. Key değişikliği kabul edilsin mi?",
                    "old_key": existing_device["public_key"],
                    "new_key": client_static_b64_str,
                    "code": state.sas_code,
                    "server_static_pub": b64e(server_static_pub),
                }
            )
            state.phase = PHASE_TOFU_PENDING
            print(f"[tofu] mismatch: {device_id} (old vs new key)")
            return

    # Pin the public key (TOFU: trust on first use)
    db.set_device_public_key(device_id, client_static_b64_str)

    # Send SAS code to client for display (M2.1: include server_static_pub for transcript)
    await conn.send(
        {
            "type": "sas_confirm",
            "code": state.sas_code,
            "client_static_pub": client_static_b64_str,
            "server_static_pub": b64e(server_static_pub),
        }
    )

    state.phase = PHASE_SAS_PENDING
    print(f"[noise] SAS derived: {device_id} -> {state.sas_code}")


async def handle_echo(conn: Connection, msg: dict) -> None:
    """Handle encrypted echo test message."""
    device_id = conn.device_id
    if not device_id:
        await conn.send({"type": "error", "error": "not_hello_first"})
        return

    if device_id not in _handshakes:
        await conn.send({"type": "error", "error": "no_handshake_state"})
        return

    state = _handshakes[device_id]

    if state.phase not in (PHASE_CONFIRMED, PHASE_SECURE) or not state.send_key or not state.recv_key:
        await conn.send({"type": "error", "error": "handshake_not_complete"})
        return

    # Decrypt the echo message using recv_key
    ciphertext_b64 = msg.get("ciphertext")
    if not ciphertext_b64:
        await conn.send({"type": "error", "error": "missing_ciphertext"})
        return

    try:
        ciphertext = b64d(ciphertext_b64)
        nonce = crypto.make_nonce(state.recv_nonce_counter)
        print(
            f"[AEAD-RX] n={state.recv_nonce_counter} "
            f"key={state.recv_key[:8].hex()} "
            f"nonce={nonce.hex()} "
            f"ad= "
            f"ct={ciphertext[:16].hex()}"
        )
        plaintext = crypto.decrypt(state.recv_key, nonce, ciphertext)
        state.recv_nonce_counter += 1

        # Send encrypted echo back using send_key
        reply_nonce = crypto.make_nonce(state.send_nonce_counter)
        reply_ciphertext = crypto.encrypt(state.send_key, reply_nonce, plaintext)
        state.send_nonce_counter += 1

        await conn.send(
            {
                "type": "echo_response",
                "ciphertext": b64e(reply_ciphertext),
            }
        )
        print(f"[echo] {device_id}: decrypted and echoed {len(plaintext)} bytes")

    except Exception as e:
        key_prefix = state.recv_key[:4].hex() if state.recv_key else "none"
        nonce_hex = nonce.hex() if "nonce" in locals() else "none"
        ct_len = len(ciphertext) if "ciphertext" in locals() else 0
        print(
            f"[echo][decrypt_failed] role=client->server device={device_id} "
            f"frame={msg.get('type', 'echo')} n={state.recv_nonce_counter} "
            f"key_prefix={key_prefix} nonce={nonce_hex} ct_len={ct_len} err={e}"
        )
        await conn.send({"type": "error", "error": f"decrypt_failed: {str(e)}"})


# ---------------------------------------------------------------- M4 transfer helpers

_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SAFE_NAME_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]+')


def _safe_transfer_id(tid: str) -> str:
    cleaned = _SAFE_ID_RE.sub("_", (tid or "").strip()).strip("._-")
    if not cleaned:
        raise ValueError("invalid transfer_id")
    return cleaned[:128]


def sanitize_filename(name: str) -> str:
    """Strip path traversal, separators, and unsafe characters from filenames."""
    raw = (name or "").replace("\\", "/")
    base = raw.split("/")[-1]
    base = _SAFE_NAME_RE.sub("_", base).strip().strip(".")
    if not base or base in (".", ".."):
        return "file.bin"
    return base[:180]


def safe_download_path(base_dir: Path, name: str) -> Path:
    """Resolve `name` safely inside `base_dir` (blocks path traversal)."""
    cleaned = sanitize_filename(name)
    base_resolved = base_dir.resolve()
    target = (base_resolved / cleaned).resolve()
    if target.parent != base_resolved:
        raise ValueError("path traversal detected")
    return target


_NULL_BYTE = "\x00"


def safe_rel_path(rel_path: str) -> str:
    """Validate and normalize a receiver-side relative path.

    Blocks:
      - null bytes,
      - absolute paths,
      - any ".." component (path traversal out of the download root).

    Returns a normalized path using forward slashes, safe to join under a
    download base directory. Raises ValueError on any violation.
    """
    if rel_path is None:
        raise ValueError("rel_path is required")
    raw = str(rel_path)
    if _NULL_BYTE in raw:
        raise ValueError("null byte in rel_path")
    # Normalize backslashes to forward slashes.
    raw = raw.replace("\\", "/")
    # Reject absolute paths.
    if raw.startswith("/") or (len(raw) >= 2 and raw[1] == ":"):
        raise ValueError("absolute rel_path not allowed")
    parts = [p for p in raw.split("/") if p not in ("", ".")]
    if any(part == ".." for part in parts):
        raise ValueError("path traversal in rel_path")
    if not parts:
        raise ValueError("empty rel_path")
    # Reject components that are themselves dangerous on the receiver FS.
    for part in parts:
        if part in (".", ".."):
            raise ValueError("path traversal in rel_path")
        if _SAFE_NAME_RE.search(part):
            raise ValueError(f"unsafe path component: {part!r}")
    return "/".join(parts)


def safe_download_path_rel(base_dir: Path, rel_path: str) -> Path:
    """Resolve `rel_path` safely under `base_dir`, creating no directories.

    The returned path's parent is `base_dir/<relative parent dirs>`; callers
    should mkdir the parent before writing. Blocks path traversal.
    """
    rel = safe_rel_path(rel_path)
    base_resolved = base_dir.resolve()
    target = (base_resolved / rel).resolve()
    if base_resolved not in target.parents and target != base_resolved:
        raise ValueError("path traversal detected")
    return target


def _partial_meta_path(transfer_id: str) -> Path:
    safe_tid = _safe_transfer_id(transfer_id)
    PARTIAL_DIR.mkdir(parents=True, exist_ok=True)
    return PARTIAL_DIR / f"{safe_tid}.json"


def persist_transfer_bitmap(transfer_id: str, meta: dict) -> Path:
    """Persist transfer metadata + received/acked chunk bitmap under downloads/.partial."""
    path = _partial_meta_path(transfer_id)
    payload = dict(meta)
    payload["updated_at"] = time.time()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)
    return path


def load_transfer_bitmap(transfer_id: str) -> Optional[dict]:
    """Load persisted transfer metadata/bitmap if present."""
    try:
        path = _partial_meta_path(transfer_id)
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return None


def cleanup_partial(transfer_id: str) -> int:
    """Remove all partial artifacts (.json/.part/.tmp) for a transfer_id.

    `.invalid` files are evidence of a hash-mismatch failure and must be kept
    (never served for download, but never auto-deleted here).
    """
    try:
        safe_tid = _safe_transfer_id(transfer_id)
    except ValueError:
        return 0
    if not PARTIAL_DIR.exists():
        return 0
    removed = 0
    for p in PARTIAL_DIR.glob(f"{safe_tid}.*"):
        if p.name.endswith(".invalid"):
            continue
        try:
            p.unlink()
            removed += 1
        except OSError:
            pass
    return removed


def cleanup_stale_partials_for_device(
    device_id: str,
    max_age_seconds: Optional[float] = None,
) -> int:
    """Clean up non-completed partial transfer files tied to a disconnected device.

    When `max_age_seconds` is provided, partials modified more recently than the
    grace window are preserved so reconnect/resume (`file_resume`) can continue.
    """
    removed = 0
    now = time.time()
    for tid, meta in list(_transfers.items()):
        if meta.get("status") in ("completed", "invalid"):
            continue
        if meta.get("from_device_id") == device_id or meta.get("to_device_id") == device_id:
            if max_age_seconds is not None:
                p = _partial_meta_path(tid)
                try:
                    if p.exists() and (now - p.stat().st_mtime) < max_age_seconds:
                        continue
                except OSError:
                    pass
            meta["status"] = "aborted"
            removed += cleanup_partial(tid)
    return removed


def mark_invalid(path: Path) -> Path:
    """Rename a failed-hash file with `.invalid` suffix so it is never served."""
    invalid_path = path if path.name.endswith(".invalid") else path.with_name(path.name + ".invalid")
    if path.exists():
        path.replace(invalid_path)
    return invalid_path


def _run_transcode_hook_safe(final_path: Path) -> None:
    """Schedule optional HEVC->H.264 post-process hook without failing the transfer."""
    async def _runner() -> None:
        try:
            res = await transcode.transcode_hevc_to_h264_async(final_path)
            if not res.get("ok") and not res.get("skipped"):
                print(f"[transcode] non-fatal warning: {res.get('reason')}")
        except Exception as e:
            print(f"[transcode] non-fatal error: {e}")

    try:
        loop = asyncio.get_running_loop()
        loop.create_task(_runner())
    except RuntimeError:
        pass


def finalize_verified_file(
    transfer_id: str,
    expected_sha256: str,
    temp_path: Path,
    final_name: str,
    base_dir: Optional[Path] = None,
    rel_path: Optional[str] = None,
) -> dict:
    """Verify SHA-256 of `temp_path`.

    - On mismatch: rename to `.invalid` (do not expose for download).
    - On match: move atomically into `base_dir`. When `rel_path` is given
      (M5 folder transfers), the folder structure is preserved under
      `base_dir/<rel_path>` (parent directories are created); otherwise the
      file is placed directly in `base_dir` using the sanitized `final_name`.
      Clean `.partial` and trigger the optional HEVC transcode hook.
    """
    target_dir = base_dir or DOWNLOADS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    if not temp_path.exists():
        emit_transfer_event("transfer.failed", transfer_id, final_name, 0, False)
        return {"ok": False, "status": "missing", "path": None}
    size_bytes = temp_path.stat().st_size
    _t0 = time.monotonic()
    h = hashlib.sha256()
    with temp_path.open("rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    _t_sha = time.monotonic() - _t0
    actual = h.hexdigest()
    if expected_sha256 and actual.lower() != expected_sha256.strip().lower():
        invalid_path = mark_invalid(temp_path)
        cleanup_partial(transfer_id)
        if transfer_id in _transfers:
            _transfers[transfer_id]["status"] = "invalid"
        print(
            f"[transfer] {transfer_id} hash_mismatch sha256_verify_ms={_t_sha*1000:.0f} "
            f"actual={actual} expected={expected_sha256}"
        )
        emit_transfer_event("transfer.failed", transfer_id, final_name, size_bytes, False)
        return {"ok": False, "status": "invalid", "path": str(invalid_path), "sha256": actual}
    if rel_path:
        dest = safe_download_path_rel(target_dir, rel_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
    else:
        dest = safe_download_path(target_dir, final_name)
    temp_path.replace(dest)
    cleanup_partial(transfer_id)
    if transfer_id in _transfers:
        _transfers[transfer_id]["status"] = "completed"
    _t1 = time.monotonic()
    _run_transcode_hook_safe(dest)
    _t_transcode = time.monotonic() - _t1
    print(
        f"[transfer] {transfer_id} completed sha256_verify_ms={_t_sha*1000:.0f} "
        f"transcode_ms={_t_transcode*1000:.0f} path={dest}"
    )
    emit_transfer_event("transfer.completed", transfer_id, final_name, size_bytes, True)
    return {"ok": True, "status": "completed", "path": str(dest), "sha256": actual}


# ---------------------------------------------------------------- WebSocket


@app.websocket("/ws")
async def ws_hub(websocket: WebSocket) -> None:
    await websocket.accept()
    client = websocket.client.host if websocket.client else "?"
    conn = Connection(websocket=websocket)
    hub.add(conn)
    print(f"[ws] bağlantı geldi: {client}")
    try:
        while True:
            data = await websocket.receive_text()
            try:
                msg = json.loads(data)
            except json.JSONDecodeError:
                await conn.send({"type": "error", "error": "invalid_json"})
                continue

            mtype = msg.get("type")

            if mtype == "hello":
                device_id = (msg.get("device_id") or "").strip()
                name = (msg.get("name") or "").strip()
                if not device_id or not name:
                    await conn.send({"type": "error", "error": "missing_fields"})
                    continue
                conn.device_id = device_id
                conn.name = name
                await conn.send({"type": "welcome", "device_id": device_id})
                await hub.broadcast(_presence_payload(), exclude=websocket)
                print(f"[ws] hello: {name} ({device_id})")

            elif mtype == "ping":
                await conn.send({"type": "pong"})

            elif mtype == "key_exchange":
                await handle_key_exchange(conn, msg)

            elif mtype == "sas_confirm":
                await handle_sas_confirm(conn, msg)

            elif mtype == "echo":
                await handle_echo(conn, msg)

            elif mtype in M4_RELAY_TYPES:
                # M3/M4: relay transfer + ack/resume frames to the target device over WS.
                if not conn.device_id:
                    await conn.send({"type": "error", "error": "not_hello_first"})
                    continue
                target = (msg.get("to_device_id") or "").strip()
                if not target:
                    await conn.send({"type": "error", "error": "missing_to_device_id"})
                    continue
                tid = msg.get("transfer_id")
                if mtype == "offer" and tid:
                    raw_size = msg.get("file_size") or 0
                    if raw_size and int(raw_size) > MAX_TRANSFER_BYTES:
                        await conn.send(
                            {
                                "type": "error",
                                "error": "file_too_large",
                                "transfer_id": tid,
                                "max_bytes": MAX_TRANSFER_BYTES,
                            }
                        )
                        continue
                    safe_name = sanitize_filename(msg.get("file_name") or "file.bin")
                    msg["file_name"] = safe_name
                    # M5: guard the receiver-side relative path so a malicious
                    # sender cannot force a traversal/absolute/null-byte write.
                    rel_path = (msg.get("rel_path") or "").strip() or safe_name
                    try:
                        rel_path = safe_rel_path(rel_path)
                    except ValueError:
                        await conn.send(
                            {
                                "type": "error",
                                "error": "invalid_rel_path",
                                "transfer_id": tid,
                                "rel_path": msg.get("rel_path"),
                            }
                        )
                        continue
                    msg["rel_path"] = rel_path
                    meta = {
                        "transfer_id": tid,
                        "file_name": safe_name,
                        "rel_path": rel_path,
                        "file_size": raw_size,
                        "chunk_count": int(msg.get("chunk_count") or 0),
                        "sha256": msg.get("sha256"),
                        "supports": msg.get("supports") or [],
                        "status": "offered",
                        "bitmap": [],
                        "from_device_id": conn.device_id,
                        "to_device_id": target,
                        "ts": msg.get("ts"),
                    }
                    _transfers[tid] = meta
                    try:
                        persist_transfer_bitmap(tid, meta)
                    except (OSError, ValueError):
                        pass
                elif mtype == "accept" and tid and tid in _transfers:
                    _transfers[tid]["status"] = "transferring"
                    try:
                        persist_transfer_bitmap(tid, _transfers[tid])
                    except (OSError, ValueError):
                        pass
                elif mtype == "file_ack" and tid and tid in _transfers:
                    idx = msg.get("index")
                    if isinstance(idx, int) and idx >= 0:
                        bm = _transfers[tid].setdefault("bitmap", [])
                        if idx not in bm:
                            bm.append(idx)
                        try:
                            persist_transfer_bitmap(tid, _transfers[tid])
                        except (OSError, ValueError):
                            pass
                elif mtype in ("reject", "abort") and tid:
                    transfer_meta = _transfers.get(tid, {})
                    if tid in _transfers:
                        _transfers[tid]["status"] = "aborted"
                    cleanup_partial(tid)
                    emit_transfer_event(
                        "transfer.failed",
                        tid,
                        transfer_meta.get("file_name") or "unknown",
                        transfer_meta.get("file_size") or 0,
                        False,
                    )
                elif mtype == "complete" and tid:
                    if tid in _transfers:
                        _transfers[tid]["status"] = "completed"
                    cleanup_partial(tid)

                sent = await hub.relay_frame(target, msg)
                if mtype == "complete" and tid and sent > 0:
                    transfer_meta = _transfers.get(tid, {})
                    emit_transfer_event(
                        "transfer.completed",
                        tid,
                        transfer_meta.get("file_name") or "unknown",
                        transfer_meta.get("file_size") or 0,
                        False,  # The WebSocket relay has not verified the receiver's final hash.
                    )
                if mtype == "offer":
                    if sent == 0:
                        online_ids = [d.get("id") for d in hub.online_devices()]
                        print(
                            f"[relay][offer] HEDEF BULUNAMADI/OFFLINE: tid={tid} "
                            f"from={conn.device_id} to={target} online={online_ids}"
                        )
                    else:
                        print(
                            f"[relay][offer] iletildi: tid={tid} "
                            f"from={conn.device_id} to={target} sent={sent}"
                        )
                if sent == 0:
                    await conn.send(
                        {
                            "type": "error",
                            "error": "target_offline",
                            "to_device_id": target,
                            "transfer_id": tid,
                            "frame_type": mtype,
                        }
                    )

            else:
                await conn.send({"type": "error", "error": "unknown_type"})

    except WebSocketDisconnect:
        print(f"[ws] bağlantı koptu: {client}")
    except ConnectionResetError:
        # WinError 10054: peer forcibly closed — normal on browser/phone tab close
        print(f"[ws] bağlantı sıfırlandı (istemci kapattı): {client}")
    except OSError as e:
        # Other low-level socket errors (e.g. WinError 10053 aborted)
        print(f"[ws] bağlantı hatası ({e.errno}): {client}")
    finally:
        hub.remove(websocket)
        if conn.device_id:
            # Wi-Fi koptması gibi geçici bir bağlantı kaybında transferi erken
            # "aborted" işaretleme ve .partial dosyasını silme; istemci yeniden
            # bağlandığında kaldığı yerden (file_resume / bitmap) devam edebilir.
            # cleanup_stale_partials_for_device(conn.device_id) burada çağrılmaz.
            # Phone went offline: broadcast presence (device stays in registry)
            await hub.broadcast(_presence_payload())
            print(f"[ws] offline: {conn.name} ({conn.device_id})")


# Static files mounted last so they don't shadow /health, /ws, /api/*
app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web")
