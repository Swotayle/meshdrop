"""MeshDrop M4 canlı WS RST/kopma/resume, transcode geçici dosya temizliği ve JS suite testleri."""

import base64
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import uvicorn

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server import db, main, transcode  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _ws_connect(port: int) -> tuple[socket.socket, bytes]:
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    s.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(1)
        if not chunk:
            raise RuntimeError("WS handshake closed")
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    if b"101" not in head.split(b"\r\n")[0]:
        raise RuntimeError(f"WS upgrade failed: {head!r}")
    return s, rest


def _ws_send(s: socket.socket, obj: dict) -> None:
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


def _read_exact(s: socket.socket, n: int, buf: bytes) -> tuple[bytes, bytes]:
    while len(buf) < n:
        chunk = s.recv(4096)
        if not chunk:
            raise RuntimeError("WS socket closed")
        buf += chunk
    return buf[:n], buf[n:]


def _ws_wait_type(s: socket.socket, buf: bytes, target_type: str, timeout: float = 5.0) -> tuple[dict, bytes]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        s.settimeout(max(0.1, deadline - time.monotonic()))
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
        if opcode == 8:
            raise RuntimeError("WS close frame received")
        if opcode == 9:  # ping -> pong
            continue
        if opcode == 1:
            msg = json.loads(data.decode())
            if msg.get("type") == target_type:
                return msg, buf
    raise TimeoutError(f"Timeout waiting for WS message type={target_type}")


class TestM4WsDisconnectAndResume(unittest.TestCase):
    """Gerçek canlı uvicorn WS sunucusu üzerinde RST (1006) kopması ve bitmap resume doğrulaması."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self._orig_downloads = main.DOWNLOADS_DIR
        self._orig_partial = main.PARTIAL_DIR
        self._orig_db = db.DB_PATH
        main.DOWNLOADS_DIR = Path(self._tmp.name) / "downloads"
        main.PARTIAL_DIR = main.DOWNLOADS_DIR / ".partial"
        db.DB_PATH = Path(self._tmp.name) / "test_meshdrop.db"
        main._transfers.clear()
        main.hub._conns.clear()

        self.port = _free_port()
        config = uvicorn.Config(main.app, host="127.0.0.1", port=self.port, log_level="warning")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()

        deadline = time.monotonic() + 5.0
        while not self.server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        if not self.server.started:
            raise RuntimeError("Test uvicorn server did not start")

    def tearDown(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)
        main.DOWNLOADS_DIR = self._orig_downloads
        main.PARTIAL_DIR = self._orig_partial
        db.DB_PATH = self._orig_db
        main._transfers.clear()
        main.hub._conns.clear()
        self._tmp.cleanup()

    def test_ws_rst_disconnect_preserves_partial_and_resumes_bitmap(self) -> None:
        tid = "tid-ws-rst-resume-1"
        s_sender, buf_s = _ws_connect(self.port)
        s_recv = None
        s_recv2 = None
        try:
            _ws_send(s_sender, {"type": "hello", "device_id": "sender-1", "name": "PC"})
            w1, buf_s = _ws_wait_type(s_sender, buf_s, "welcome")
            self.assertEqual(w1["device_id"], "sender-1")

            s_recv, buf_r = _ws_connect(self.port)
            _ws_send(s_recv, {"type": "hello", "device_id": "recv-1", "name": "Phone"})
            w2, buf_r = _ws_wait_type(s_recv, buf_r, "welcome")
            self.assertEqual(w2["device_id"], "recv-1")

            _ws_send(
                s_sender,
                {
                    "type": "offer",
                    "transfer_id": tid,
                    "to_device_id": "recv-1",
                    "from_device_id": "sender-1",
                    "file_name": "video.mp4",
                    "rel_path": "video.mp4",
                    "file_size": 262144,
                    "chunk_count": 4,
                    "sha256": "a" * 64,
                    "supports": ["ack", "resume"],
                },
            )
            offer_msg, buf_r = _ws_wait_type(s_recv, buf_r, "offer")
            self.assertEqual(offer_msg["transfer_id"], tid)

            _ws_send(
                s_recv,
                {
                    "type": "accept",
                    "transfer_id": tid,
                    "to_device_id": "sender-1",
                    "from_device_id": "recv-1",
                },
            )
            acc_msg, buf_s = _ws_wait_type(s_sender, buf_s, "accept")
            self.assertEqual(acc_msg["transfer_id"], tid)

            for idx in (0, 1):
                _ws_send(
                    s_recv,
                    {
                        "type": "file_ack",
                        "transfer_id": tid,
                        "index": idx,
                        "to_device_id": "sender-1",
                        "from_device_id": "recv-1",
                    },
                )
                ack_msg, buf_s = _ws_wait_type(s_sender, buf_s, "file_ack")
                self.assertEqual(ack_msg["index"], idx)

            # Wi-Fi kopması / TCP RST (1006) simülasyonu
            s_recv.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s_recv.close()
            s_recv = None

            # Sunucu disconnect'i işleyip presence yayınlayana kadar bekle
            pres, buf_s = _ws_wait_type(s_sender, buf_s, "presence")
            self.assertNotIn("recv-1", pres.get("online", []))

            # Partial bitmap ve transferring durumu korunmalı (erken aborted yapılmamalı)
            loaded = main.load_transfer_bitmap(tid)
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded["bitmap"], [0, 1])
            self.assertEqual(main._transfers[tid]["status"], "transferring")

            # Grace süresi içindeki kopmalarda stale cleanup temizlememeli
            removed = main.cleanup_stale_partials_for_device("recv-1", max_age_seconds=600)
            self.assertEqual(removed, 0)
            self.assertIsNotNone(main.load_transfer_bitmap(tid))

            # Alıcı offline iken gönderici çerçeve atarsa target_offline döner ama transfer aborted olmaz
            _ws_send(
                s_sender,
                {
                    "type": "chunk",
                    "transfer_id": tid,
                    "index": 2,
                    "data": "AAAA",
                    "to_device_id": "recv-1",
                    "from_device_id": "sender-1",
                },
            )
            err_msg, buf_s = _ws_wait_type(s_sender, buf_s, "error")
            self.assertEqual(err_msg["error"], "target_offline")
            self.assertEqual(main._transfers[tid]["status"], "transferring")

            # Alıcı yeniden bağlanır ve file_resume ile kaldığı yerden ister
            s_recv2, buf_r2 = _ws_connect(self.port)
            _ws_send(s_recv2, {"type": "hello", "device_id": "recv-1", "name": "Phone"})
            w3, buf_r2 = _ws_wait_type(s_recv2, buf_r2, "welcome")
            self.assertEqual(w3["device_id"], "recv-1")

            _ws_send(
                s_recv2,
                {
                    "type": "file_resume",
                    "transfer_id": tid,
                    "to_device_id": "sender-1",
                    "from_device_id": "recv-1",
                },
            )
            resume_req, buf_s = _ws_wait_type(s_sender, buf_s, "file_resume")
            self.assertEqual(resume_req["transfer_id"], tid)

            _ws_send(
                s_sender,
                {
                    "type": "file_resume_info",
                    "transfer_id": tid,
                    "missing": [2, 3],
                    "to_device_id": "recv-1",
                    "from_device_id": "sender-1",
                },
            )
            resume_info, buf_r2 = _ws_wait_type(s_recv2, buf_r2, "file_resume_info")
            self.assertEqual(resume_info["missing"], [2, 3])

            _ws_send(
                s_sender,
                {
                    "type": "complete",
                    "transfer_id": tid,
                    "to_device_id": "recv-1",
                    "from_device_id": "sender-1",
                },
            )
            comp_msg, buf_r2 = _ws_wait_type(s_recv2, buf_r2, "complete")
            self.assertEqual(comp_msg["transfer_id"], tid)
            self.assertIsNone(main.load_transfer_bitmap(tid))
            self.assertEqual(main._transfers[tid]["status"], "completed")
        finally:
            for sock in (s_sender, s_recv, s_recv2):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass


class TestM4TranscodeTempCleanup(unittest.TestCase):
    """Hatalı veya zaman aşımına uğrayan HEVC transcode işlemlerinde geçici dosya temizliği."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.src = Path(self._tmp.name) / "clip.mp4"
        self.src.write_bytes(b"original-hevc-bytes")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_timeout_cleans_temp_file_and_preserves_original(self) -> None:
        tmp_out = self.src.with_name("clip.h264.tmp.mp4")

        def fake_run_timeout(*args, **kwargs):
            tmp_out.write_bytes(b"partial-transcode")
            raise subprocess.TimeoutExpired(cmd="ffmpeg", timeout=1)

        with mock.patch.dict(os.environ, {"MESHDROP_TRANSCODE_HEVC": "1"}, clear=True):
            with mock.patch.object(transcode, "has_hevc_stream", return_value=True):
                with mock.patch.object(transcode, "_run", side_effect=fake_run_timeout):
                    res = transcode.transcode_hevc_to_h264("ffmpeg", "ffprobe", self.src)

        self.assertFalse(res["ok"])
        self.assertFalse(tmp_out.exists(), "Zaman aşımı sonrası .h264.tmp.mp4 temizlenmeli")
        self.assertTrue(self.src.exists(), "Orijinal dosya korunmalı")
        self.assertEqual(self.src.read_bytes(), b"original-hevc-bytes")


class TestM3JsSuitesViaDiscover(unittest.TestCase):
    """unittest discover çalıştırıldığında M3 JS testlerinin de koşmasını sağlar."""

    def _run_script(self, rel_path: str) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / rel_path)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"{rel_path} başarısız oldu (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}",
        )

    def test_m3_sha256_js_suite(self) -> None:
        self._run_script("tests/test_m3_sha256.py")

    def test_m3_transfer_js_suite(self) -> None:
        self._run_script("tests/test_m3_transfer.py")


if __name__ == "__main__":
    unittest.main()
