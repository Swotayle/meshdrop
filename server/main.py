import json
import socket
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from server import db, pairing
from server.hub import Connection, hub

WEB_DIR = Path(__file__).resolve().parent.parent / "web"


def get_lan_ip() -> str:
    """Return the primary LAN IPv4 address (8.8.8.8 probe, no real traffic sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    ip = get_lan_ip()
    app.state.lan_ip = ip
    app.state.current_pairing = pairing.create_pairing()
    print("=" * 52)
    print("  MeshDrop M1")
    print(f"  LAN IP   : {ip}")
    print(f"  Web/API  : http://{ip}:8765")
    print(f"  Pair     : http://{ip}:8765/pair")
    print("=" * 52)
    yield
    print("Sunucu kapatıldı.")


app = FastAPI(title="MeshDrop", lifespan=lifespan)

FAVICON_SVG = (
    b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    b'<rect width="32" height="32" rx="6" fill="#0f1115"/>'
    b'<circle cx="16" cy="16" r="9" fill="none" stroke="#22c55e" stroke-width="3"/>'
    b"</svg>"
)


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    return Response(content=FAVICON_SVG, media_type="image/svg+xml")


@app.get("/health")
def health() -> JSONResponse:
    return JSONResponse(
        {
            "status": "ok",
            "milestone": "M1",
            "lan_ip": app.state.lan_ip,
            "port": 8765,
        }
    )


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
            "url": f"http://{app.state.lan_ip}:8765/pair#{p['token']}",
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
    await hub.broadcast(
        {
            "type": "presence",
            "online": hub.online_device_ids(),
            "devices": db.list_devices(),
        }
    )
    print(f"[pair] eşleşti: {name} ({device_id}) via {'token' if token else 'code'}")

    return JSONResponse(
        {
            "status": "paired",
            "device_id": device_id,
            "name": name,
            "devices": db.list_devices(),
        },
        status_code=201,
    )


def ip_of(request: Request) -> str:
    return request.client.host if request.client else "?"


@app.get("/api/devices")
def api_devices() -> JSONResponse:
    online = hub.online_device_ids()
    devices = db.list_devices()
    for d in devices:
        d["online"] = d["id"] in online
    return JSONResponse({"devices": devices})


@app.delete("/api/devices/{device_id}")
async def api_device_delete(device_id: str) -> JSONResponse:
    ok = db.delete_device(device_id)
    if not ok:
        return JSONResponse({"error": "not_found"}, status_code=404)
    db.revoke_pairings_for_device(device_id)
    await hub.kick_device(device_id, reason="removed")
    await hub.broadcast(
        {
            "type": "presence",
            "online": hub.online_device_ids(),
            "devices": db.list_devices(),
        }
    )
    print(f"[device] kaldırıldı: {device_id}")
    return JSONResponse({"status": "deleted", "device_id": device_id})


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
                await hub.broadcast(
                    {
                        "type": "presence",
                        "online": hub.online_device_ids(),
                        "devices": db.list_devices(),
                    },
                    exclude=websocket,
                )
                print(f"[ws] hello: {name} ({device_id})")

            elif mtype == "ping":
                await conn.send({"type": "pong"})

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
            # Phone went offline: broadcast presence (device stays in registry)
            await hub.broadcast(
                {
                    "type": "presence",
                    "online": hub.online_device_ids(),
                    "devices": db.list_devices(),
                }
            )
            print(f"[ws] offline: {conn.name} ({conn.device_id})")


# Static files mounted last so they don't shadow /health, /ws, /api/*
app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web")