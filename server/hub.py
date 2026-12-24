"""In-memory WebSocket hub for M1 presence (device registry lives in db.py).

- Each connection registers a device_id after sending {"type":"hello"}.
- Presence broadcasts go to all connections on presence changes.
- "kaldır" (DELETE /api/devices/{id}) -> hub.kick_device sends a "removed"
  frame and closes that socket.
"""

import asyncio
import json
from dataclasses import dataclass, field

from fastapi import WebSocket


@dataclass
class Connection:
    websocket: WebSocket
    device_id: str | None = None
    name: str | None = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def send(self, payload: dict) -> None:
        async with self.lock:
            await self.websocket.send_text(json.dumps(payload, default=_json_default))


def _json_default(obj):
    """Serialize set/frozenset as sorted lists (presence 'online' ids)."""
    if isinstance(obj, (set, frozenset)):
        return sorted(obj)
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


class Hub:
    def __init__(self) -> None:
        self._conns: dict[WebSocket, Connection] = {}

    def add(self, conn: Connection) -> None:
        self._conns[conn.websocket] = conn

    def remove(self, websocket: WebSocket) -> None:
        self._conns.pop(websocket, None)

    def find_by_device(self, device_id: str) -> Connection | None:
        for c in self._conns.values():
            if c.device_id == device_id:
                return c
        return None

    def online_device_ids(self) -> set[str]:
        return {c.device_id for c in self._conns.values() if c.device_id}

    def online_devices(self) -> list[dict]:
        seen: dict[str, dict] = {}
        for c in self._conns.values():
            if not c.device_id:
                continue
            if c.device_id not in seen or (c.name and not seen[c.device_id]["name"]):
                seen[c.device_id] = {"id": c.device_id, "name": c.name or ""}
        return list(seen.values())

    async def broadcast(self, payload: dict, exclude: WebSocket | None = None) -> None:
        dead: list[WebSocket] = []
        for ws, c in self._conns.items():
            if ws is exclude:
                continue
            try:
                await c.send(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.remove(ws)

    async def kick_device(self, device_id: str, reason: str = "removed") -> bool:
        """Send a final frame then close the socket of a device. Returns True if found."""
        conn = self.find_by_device(device_id)
        if conn is None:
            return False
        try:
            await conn.send({"type": "removed", "device_id": device_id, "reason": reason})
            await conn.websocket.close(code=4001, reason=reason)
        except Exception:
            pass
        self.remove(conn.websocket)
        return True

    async def send_to_device(self, device_id: str, payload: dict) -> int:
        """Relay a JSON frame to all connections of `device_id`. Returns recipient count."""
        sent = 0
        dead: list = []
        for ws, c in self._conns.items():
            if c.device_id != device_id:
                continue
            try:
                await c.send(payload)
                sent += 1
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.remove(ws)
        return sent

    async def relay_frame(self, target_device_id: str, payload: dict) -> int:
        """M4 helper: relay transfer/ack/resume frames to target device."""
        return await self.send_to_device(target_device_id, payload)


hub = Hub()