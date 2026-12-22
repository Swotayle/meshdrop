# Debug: connect, hello, ping/pong, then DELETE the device and see what arrives.
import json
import sys
import time

sys.path.insert(0, r"C:\API_DENEME2\tests")
from verify_m1 import ws_client, ws_send, wait_frame, ws_recv, http, wait_closed

DEV = "eeeeeeee-4eee-4eee-8eee-eeeeeeeeeeee"

s, buf = ws_client()
ws_send(s, {"type": "hello", "device_id": DEV, "name": "Debug-2"})
msg, buf = wait_frame(s, buf, "welcome", timeout=5)
print("welcome:", msg)

# ping -> pong
ws_send(s, {"type": "ping"})
msg, buf = wait_frame(s, buf, "pong", timeout=3)
print("pong:", msg)

st, body = http("POST", "/api/pair/new")
token = body["token"]
st, body = http("POST", "/api/pair/redeem", {"token": token, "name": "Debug-2", "device_id": DEV})
print("redeem:", st, body.get("status"))

st, body = http("GET", "/api/devices")
online = [d["id"] for d in body["devices"] if d.get("online")]
print("online ids:", online)

st, body = http("DELETE", f"/api/devices/{DEV}")
print("delete:", st, body)

# Now read raw frames for 5 seconds
end = time.time() + 5
while time.time() < end:
    opcode, data, buf = ws_recv(s, buf, timeout=1.0)
    if opcode is None:
        print("recv timeout")
        continue
    if opcode == 0x8:
        print("CLOSE frame received:", data[:2].hex() if len(data) >= 2 else data)
        break
    if opcode == 0x1:
        print("TEXT frame:", data.decode()[:200])
    else:
        print("opcode", opcode, "len", len(data))

s.close()