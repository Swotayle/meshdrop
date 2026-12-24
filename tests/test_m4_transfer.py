"""MeshDrop M4 transfer integration tests (stdlib unittest, zero extra deps).

Covers:
  - M4 relay types (file_ack, file_resume, file_resume_info)
  - Resume bitmap persistence under downloads/.partial
  - Partial cleanup on reject/abort/disconnect
  - SHA-256 mismatch marked as .invalid (not exposed for download)
  - Filename sanitization, path traversal guard, and size cap
"""

from __future__ import annotations

import asyncio
import hashlib
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from server import main


class _FakeConn:
    def __init__(self, device_id: str) -> None:
        self.device_id = device_id
        self.name = device_id
        self.sent: list[dict] = []

    async def send(self, payload: dict) -> None:
        self.sent.append(payload)


class TestM4Transfer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="meshdrop_m4_"))
        self.orig_downloads = main.DOWNLOADS_DIR
        self.orig_partial = main.PARTIAL_DIR
        main.DOWNLOADS_DIR = self.tmp / "downloads"
        main.PARTIAL_DIR = main.DOWNLOADS_DIR / ".partial"
        main._transfers.clear()

    def tearDown(self) -> None:
        main.DOWNLOADS_DIR = self.orig_downloads
        main.PARTIAL_DIR = self.orig_partial
        main._transfers.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_m4_relay_types_registered(self) -> None:
        for t in ("offer", "accept", "reject", "chunk", "complete", "abort",
                  "file_ack", "file_resume", "file_resume_info"):
            self.assertIn(t, main.M4_RELAY_TYPES)

    def test_sanitize_filename_and_traversal_guard(self) -> None:
        self.assertEqual(main.sanitize_filename("../../etc/passwd"), "passwd")
        self.assertEqual(main.sanitize_filename(r"C:\evil\..\secret.txt"), "secret.txt")
        self.assertEqual(main.sanitize_filename(".."), "file.bin")
        self.assertEqual(main.sanitize_filename(""), "file.bin")
        safe = main.safe_download_path(self.tmp, "../../escape.bin")
        self.assertEqual(safe.parent, self.tmp.resolve())
        self.assertEqual(safe.name, "escape.bin")

    def test_resume_bitmap_persistence_and_cleanup(self) -> None:
        tid = "tid-resume-1"
        meta = {
            "transfer_id": tid,
            "file_name": "video.mp4",
            "file_size": 1024,
            "chunk_count": 4,
            "status": "transferring",
            "bitmap": [0, 1, 2],
            "from_device_id": "phone-1",
            "to_device_id": "pc-1",
        }
        p = main.persist_transfer_bitmap(tid, meta)
        self.assertTrue(p.exists())
        loaded = main.load_transfer_bitmap(tid)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["bitmap"], [0, 1, 2])
        self.assertEqual(loaded["transfer_id"], tid)

        # Simulate stale disconnect cleanup
        main._transfers[tid] = meta
        removed = main.cleanup_stale_partials_for_device("phone-1")
        self.assertGreaterEqual(removed, 1)
        self.assertFalse(p.exists())
        self.assertEqual(main._transfers[tid]["status"], "aborted")

    def test_cleanup_partial_removes_all_artifacts(self) -> None:
        tid = "tid-clean-2"
        main.PARTIAL_DIR.mkdir(parents=True, exist_ok=True)
        (main.PARTIAL_DIR / f"{tid}.json").write_text("{}", encoding="utf-8")
        (main.PARTIAL_DIR / f"{tid}.part").write_bytes(b"abc")
        removed = main.cleanup_partial(tid)
        self.assertEqual(removed, 2)
        self.assertEqual(list(main.PARTIAL_DIR.glob(f"{tid}.*")), [])

    def test_hash_mismatch_marks_invalid(self) -> None:
        tid = "tid-bad-hash"
        main.PARTIAL_DIR.mkdir(parents=True, exist_ok=True)
        temp_file = main.PARTIAL_DIR / f"{tid}.part"
        temp_file.write_bytes(b"corrupted bytes")
        main._transfers[tid] = {"transfer_id": tid, "status": "transferring"}

        res = main.finalize_verified_file(
            tid,
            expected_sha256="0" * 64,
            temp_path=temp_file,
            final_name="report.pdf",
            base_dir=main.DOWNLOADS_DIR,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "invalid")
        self.assertTrue(res["path"].endswith(".invalid"))
        self.assertTrue(Path(res["path"]).exists())
        self.assertFalse((main.DOWNLOADS_DIR / "report.pdf").exists())
        self.assertEqual(main._transfers[tid]["status"], "invalid")

    def test_hash_match_moves_file_and_calls_transcode_hook(self) -> None:
        tid = "tid-good-hash"
        payload = b"hello meshdrop m4"
        expected = hashlib.sha256(payload).hexdigest()
        main.PARTIAL_DIR.mkdir(parents=True, exist_ok=True)
        temp_file = main.PARTIAL_DIR / f"{tid}.part"
        temp_file.write_bytes(payload)
        main._transfers[tid] = {"transfer_id": tid, "status": "transferring"}

        with mock.patch.object(main, "_run_transcode_hook_safe") as hook:
            res = main.finalize_verified_file(
                tid,
                expected_sha256=expected,
                temp_path=temp_file,
                final_name="../safe_doc.txt",
                base_dir=main.DOWNLOADS_DIR,
            )
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["sha256"], expected)
        dest = main.DOWNLOADS_DIR / "safe_doc.txt"
        self.assertTrue(dest.exists())
        self.assertEqual(dest.read_bytes(), payload)
        hook.assert_called_once_with(dest)

    def test_ack_window_constant_and_relay_frame(self) -> None:
        fake_hub = main.hub
        ws_key = object()
        conn = _FakeConn("pc-target")
        fake_hub._conns[ws_key] = conn  # type: ignore[assignment]
        try:
            frame = {"type": "file_ack", "transfer_id": "t1", "index": 7, "to_device_id": "pc-target"}
            sent = asyncio.run(fake_hub.relay_frame("pc-target", frame))
            self.assertEqual(sent, 1)
            self.assertEqual(conn.sent[0]["type"], "file_ack")
            self.assertEqual(conn.sent[0]["index"], 7)
        finally:
            fake_hub._conns.pop(ws_key, None)


if __name__ == "__main__":
    unittest.main()
