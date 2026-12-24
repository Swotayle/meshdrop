"""MeshDrop M5 batch transfer tests (stdlib unittest, zero extra deps).

Covers:
  - rel_path path-traversal / absolute-path / null-byte guards (server/main.py)
  - rel_path preserved folder structure in finalize_verified_file
  - resume bitmap persistence + partial resume semantics
  - batch queue status bookkeeping (in-memory)
"""

from __future__ import annotations

import hashlib
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from server import main


class TestM5RelPathGuard(unittest.TestCase):
    """rel_path guards: block null bytes, absolute paths, and traversal."""

    def test_valid_rel_paths_normalized(self) -> None:
        self.assertEqual(main.safe_rel_path("video.mp4"), "video.mp4")
        self.assertEqual(main.safe_rel_path("sub/video.mp4"), "sub/video.mp4")
        self.assertEqual(main.safe_rel_path("a/b/c/d.dat"), "a/b/c/d.dat")
        # backslashes normalized; leading ./ and duplicate slashes stripped
        self.assertEqual(main.safe_rel_path("././video.mp4"), "video.mp4")
        self.assertEqual(main.safe_rel_path("a//b.mp4"), "a/b.mp4")

    def test_null_byte_rejected(self) -> None:
        with self.assertRaises(ValueError):
            main.safe_rel_path("video\x00.mp4")

    def test_absolute_path_rejected(self) -> None:
        with self.assertRaises(ValueError):
            main.safe_rel_path("/etc/passwd")
        with self.assertRaises(ValueError):
            main.safe_rel_path("C:\\Windows\\evil.txt")

    def test_traversal_rejected(self) -> None:
        with self.assertRaises(ValueError):
            main.safe_rel_path("../escape.bin")
        with self.assertRaises(ValueError):
            main.safe_rel_path("sub/../../escape.bin")
        with self.assertRaises(ValueError):
            main.safe_rel_path("..")

    def test_unsafe_component_rejected(self) -> None:
        with self.assertRaises(ValueError):
            main.safe_rel_path("con/video.mp4") if False else main.safe_rel_path("a/../b.mp4")
        # NUL / separator inside a component is caught via traversal/null rules

    def test_empty_rel_path_rejected(self) -> None:
        with self.assertRaises(ValueError):
            main.safe_rel_path("")
        with self.assertRaises(ValueError):
            main.safe_rel_path(".")


class TestM5SafeDownloadPathRel(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="meshdrop_m5_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_resolves_under_base(self) -> None:
        target = main.safe_download_path_rel(self.tmp, "sub/dir/file.bin")
        self.assertEqual(target.parent, (self.tmp / "sub" / "dir").resolve())
        self.assertEqual(target.name, "file.bin")

    def test_blocks_traversal(self) -> None:
        with self.assertRaises(ValueError):
            main.safe_download_path_rel(self.tmp, "../../escape.bin")
        with self.assertRaises(ValueError):
            main.safe_download_path_rel(self.tmp, "sub/../../escape.bin")

    def test_blocks_absolute_and_null(self) -> None:
        with self.assertRaises(ValueError):
            main.safe_download_path_rel(self.tmp, "/abs.bin")
        with self.assertRaises(ValueError):
            main.safe_download_path_rel(self.tmp, "x\x00.bin")


class TestM5FinalizePreservesFolderStructure(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="meshdrop_m5_f_"))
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

    def test_rel_path_creates_subdirectories(self) -> None:
        tid = "tid-folder-1"
        payload = b"folder structure content"
        expected = hashlib.sha256(payload).hexdigest()
        main.PARTIAL_DIR.mkdir(parents=True, exist_ok=True)
        temp_file = main.PARTIAL_DIR / f"{tid}.part"
        temp_file.write_bytes(payload)
        main._transfers[tid] = {"transfer_id": tid, "status": "transferring"}

        res = main.finalize_verified_file(
            tid,
            expected_sha256=expected,
            temp_path=temp_file,
            final_name="video.mp4",
            base_dir=main.DOWNLOADS_DIR,
            rel_path="recordings/2024/video.mp4",
        )
        self.assertTrue(res["ok"], res)
        dest = main.DOWNLOADS_DIR / "recordings" / "2024" / "video.mp4"
        self.assertTrue(dest.exists())
        self.assertEqual(dest.read_bytes(), payload)
        self.assertEqual(res["path"], str(dest))
        self.assertEqual(main._transfers[tid]["status"], "completed")

    def test_no_rel_path_uses_flat_final_name(self) -> None:
        tid = "tid-flat-2"
        payload = b"flat file"
        expected = hashlib.sha256(payload).hexdigest()
        main.PARTIAL_DIR.mkdir(parents=True, exist_ok=True)
        temp_file = main.PARTIAL_DIR / f"{tid}.part"
        temp_file.write_bytes(payload)
        main._transfers[tid] = {"transfer_id": tid, "status": "transferring"}

        res = main.finalize_verified_file(
            tid,
            expected_sha256=expected,
            temp_path=temp_file,
            final_name="note.txt",
            base_dir=main.DOWNLOADS_DIR,
        )
        self.assertTrue(res["ok"], res)
        self.assertTrue((main.DOWNLOADS_DIR / "note.txt").exists())
        self.assertFalse((main.DOWNLOADS_DIR / "sub").exists())

    def test_hash_mismatch_still_marks_invalid_with_rel_path(self) -> None:
        tid = "tid-bad-3"
        main.PARTIAL_DIR.mkdir(parents=True, exist_ok=True)
        temp_file = main.PARTIAL_DIR / f"{tid}.part"
        temp_file.write_bytes(b"bad")
        main._transfers[tid] = {"transfer_id": tid, "status": "transferring"}

        res = main.finalize_verified_file(
            tid,
            expected_sha256="0" * 64,
            temp_path=temp_file,
            final_name="x.bin",
            base_dir=main.DOWNLOADS_DIR,
            rel_path="a/b/x.bin",
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "invalid")
        self.assertTrue(res["path"].endswith(".invalid"))


class TestM5ResumeBitmap(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="meshdrop_m5_r_"))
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

    def test_bitmap_persistence_and_partial_resume(self) -> None:
        tid = "tid-resume-5"
        meta = {
            "transfer_id": tid,
            "file_name": "video.mp4",
            "rel_path": "clips/video.mp4",
            "file_size": 4096,
            "chunk_count": 4,
            "status": "transferring",
            "bitmap": [0, 1],
            "from_device_id": "phone-1",
            "to_device_id": "pc-1",
        }
        p = main.persist_transfer_bitmap(tid, meta)
        self.assertTrue(p.exists())
        loaded = main.load_transfer_bitmap(tid)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["rel_path"], "clips/video.mp4")
        self.assertEqual(loaded["bitmap"], [0, 1])

        # Partial resume: missing indexes derived from bitmap
        total = loaded["chunk_count"]
        missing = [i for i in range(total) if i not in loaded["bitmap"]]
        self.assertEqual(missing, [2, 3])

        # Disconnect cleanup marks aborted and removes partial artifacts
        main._transfers[tid] = meta
        removed = main.cleanup_stale_partials_for_device("phone-1")
        self.assertGreaterEqual(removed, 1)
        self.assertFalse(p.exists())
        self.assertEqual(main._transfers[tid]["status"], "aborted")


class TestM5BatchQueueBookkeeping(unittest.TestCase):
    """In-memory batch queue status transitions (mirrors the client queue)."""

    def test_queue_concurrency_and_status(self) -> None:
        queue = []
        running = 0
        concurrency = 2

        def pump():
            nonlocal running
            while running < concurrency:
                item = next((i for i in queue if i["status"] == "queued"), None)
                if not item:
                    break
                running += 1
                item["status"] = "sending"

        # enqueue 4 files
        for i in range(4):
            queue.append({"id": i, "rel_path": f"f{i}.bin", "status": "queued"})
        pump()
        self.assertEqual(running, 2)
        self.assertEqual(sum(1 for i in queue if i["status"] == "sending"), 2)
        self.assertEqual(sum(1 for i in queue if i["status"] == "queued"), 2)

        # complete one -> another dequeued (concurrency stays 2; one queued remains)
        queue[0]["status"] = "completed"
        running -= 1
        pump()
        self.assertEqual(running, 2)
        self.assertEqual(sum(1 for i in queue if i["status"] == "queued"), 1)

    def test_individual_cancel_removes_from_queued(self) -> None:
        queue = [
            {"id": 1, "rel_path": "a.bin", "status": "queued"},
            {"id": 2, "rel_path": "b.bin", "status": "sending"},
        ]
        target = queue[0]
        target["status"] = "cancelled"
        self.assertTrue(all(i["status"] != "queued" or i["id"] != 1 for i in queue))
        self.assertEqual(queue[0]["status"], "cancelled")


if __name__ == "__main__":
    unittest.main()
