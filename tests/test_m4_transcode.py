"""MeshDrop M4 transcode hook tests (stdlib unittest, zero extra deps).

Covers:
  - Default-off guard when MESHDROP_TRANSCODE_HEVC is unset
  - MESHDROP_TRANSCODE_HEVC=1 guard when ffmpeg/ffprobe are missing
  - Non-fatal error handling when ffmpeg fails (original file untouched)
  - Async executor wrapper (transcode_hevc_to_h264_async)
"""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from server import transcode


class TestM4Transcode(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="meshdrop_tc_"))
        self.src = self.tmp / "clip.mp4"
        self.src.write_bytes(b"\x00\x00\x00\x18ftypmp42")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_disabled_by_default(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(transcode.is_enabled())
            res = transcode.transcode_hevc_to_h264("ffmpeg", "ffprobe", self.src)
        self.assertFalse(res["ok"])
        self.assertTrue(res["skipped"])
        self.assertTrue(self.src.exists())

    def test_enabled_requires_ffmpeg_and_ffprobe(self) -> None:
        with mock.patch.dict(os.environ, {"MESHDROP_TRANSCODE_HEVC": "1"}, clear=True):
            with mock.patch("shutil.which", return_value=None):
                self.assertFalse(transcode.is_enabled())

            def _which(name: str) -> str | None:
                return f"/usr/bin/{name}" if name in ("ffmpeg", "ffprobe") else None

            with mock.patch("shutil.which", side_effect=_which):
                self.assertTrue(transcode.is_enabled())

    def test_non_hevc_mp4_is_skipped(self) -> None:
        with mock.patch.dict(os.environ, {"MESHDROP_TRANSCODE_HEVC": "1"}, clear=True):
            with mock.patch("shutil.which", return_value="/usr/bin/tool"):
                with mock.patch.object(transcode, "has_hevc_stream", return_value=False):
                    res = transcode.transcode_hevc_to_h264("ffmpeg", "ffprobe", self.src)
        self.assertFalse(res["ok"])
        self.assertTrue(res["skipped"])
        self.assertTrue(self.src.exists())

    def test_ffmpeg_failure_is_non_fatal_and_preserves_original(self) -> None:
        failed_proc = subprocess.CompletedProcess(
            args=["ffmpeg"], returncode=1, stdout="", stderr="mock codec error"
        )
        with mock.patch.dict(os.environ, {"MESHDROP_TRANSCODE_HEVC": "1"}, clear=True):
            with mock.patch("shutil.which", return_value="/usr/bin/tool"):
                with mock.patch.object(transcode, "has_hevc_stream", return_value=True):
                    with mock.patch.object(transcode, "_run", return_value=failed_proc):
                        res = transcode.transcode_hevc_to_h264("ffmpeg", "ffprobe", self.src)
        self.assertFalse(res["ok"])
        self.assertFalse(res["skipped"])
        self.assertIn("ffmpeg failed", res["reason"])
        self.assertTrue(self.src.exists())

    def test_async_wrapper_runs_without_raising_when_disabled(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            res = asyncio.run(transcode.transcode_hevc_to_h264_async(self.src))
        self.assertFalse(res["ok"])
        self.assertTrue(res["skipped"])


if __name__ == "__main__":
    unittest.main()
