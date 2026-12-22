# Check hub state while a WS connection is open.
import json
import sys
import time
import urllib.request

sys.path.insert(0, r"C:\API_DENEME2\tests")
from verify_m1 import ws_client, ws_send, wait_frame, http

DEV = "cafe0000-0000-4000-8000-000000000001"

s, buf = ws_client()
ws_send(s, {"type": "hello", "device_id": DEV, "name": "Hub-Debug"})
msg, buf = wait_frame(s, buf, "welcome", timeout=3)
print("welcome:", msg)

time.sleep(0.5)
body = json.loads(urllib.request.urlopen("http://127.0.0.1:8765/api/devices").read())
print("hub while connected:", json.dumps(body.get("hub")))
print("online flags:", [(d["id"], d["online"]) for d in body["devices"]])

s.close()