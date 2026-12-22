# Simulate WinError 10054: connect WS, send hello, then SO_LINGER(0) close -> RST.
import socket
import sys

sys.path.insert(0, r"C:\API_DENEME2\tests")
from verify_m1 import ws_client, ws_send, wait_frame

s, buf = ws_client()
ws_send(s, {"type": "hello", "device_id": "reset-test-0000000001", "name": "Reset-Test"})
msg, buf = wait_frame(s, buf, "welcome", timeout=3)
print("welcome:", msg)
s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, __import__("struct").pack("ii", 1, 0))
s.close()  # sends RST instead of FIN
print("RST sent")