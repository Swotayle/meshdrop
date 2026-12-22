import socket
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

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
    ip = get_lan_ip()
    app.state.lan_ip = ip
    print("=" * 52)
    print("  MeshDrop M0")
    print(f"  LAN IP   : {ip}")
    print(f"  Web/API  : http://{ip}:8765")
    print(f"  WebSocket: ws://{ip}:8765/ws")
    print("=" * 52)
    yield
    print("Sunucu kapatıldı.")


app = FastAPI(title="MeshDrop", lifespan=lifespan)


@app.get("/health")
def health() -> JSONResponse:
    return JSONResponse(
        {
            "status": "ok",
            "milestone": "M0",
            "lan_ip": app.state.lan_ip,
            "port": 8765,
        }
    )


@app.websocket("/ws")
async def ws_hub(websocket: WebSocket) -> None:
    await websocket.accept()
    client = websocket.client.host if websocket.client else "?"
    print(f"[ws] bağlantı geldi: {client}")
    try:
        while True:
            data = await websocket.receive_text()
            # Echo pong-style: keep connection alive, log client messages
            print(f"[ws] {client}: {data}")
            await websocket.send_text("ok")
    except WebSocketDisconnect:
        print(f"[ws] bağlantı koptu: {client}")


# Static files mounted last so they don't shadow /health or /ws
app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web")