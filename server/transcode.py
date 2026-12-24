"""Optional HEVC -> H.264 post-process hook for MeshDrop M4.3.

This module is intentionally decoupled from the transfer core. It is invoked
only *after* a transfer's SHA-256 verification has succeeded, as a post-process
step. It does not touch the transfer core, Noise handshake, or any crypto.

Guard (all must hold, otherwise silently skipped):
  - MESHDROP_TRANSCODE_HEVC=1 environment variable
  - ffmpeg and ffprobe are available on PATH

Behaviour:
  - ffprobe detects only `.mp4` files that contain an HEVC (hvc1/hev1) stream.
  - The original is NEVER destroyed; a separate H.264 output is produced next
    to it (same stem, `.h264.mp4` suffix).
  - Subprocess runs in a thread executor so the asyncio event loop is not
    blocked; a timeout guards against hung transcodes.
  - A transcode error does NOT fail the transfer; it is logged structurally and
    the original verified file remains the deliverable.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

# Default timeout for a single ffprobe/ffmpeg invocation (seconds).
TRANSCODE_TIMEOUT_SECONDS = float(os.environ.get("MESHDROP_TRANSCODE_TIMEOUT", "300"))

# Executor used to run blocking ffmpeg/ffprobe off the event loop. Kept small
# (one worker) so transcode work is serialized and never competes with the
# transfer loop for the event loop.
_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="meshdrop-transcode")
_executor_lock = threading.Lock()


def is_enabled() -> bool:
    """Return True only when the HEVC transcode hook is explicitly opted in."""
    if os.environ.get("MESHDROP_TRANSCODE_HEVC", "").strip() not in ("1", "true", "yes", "on"):
        return False
    return shutil.which("ffmpeg") is not None and shutil.which("ffprobe") is not None


def _run(cmd: list[str], timeout: float) -> subprocess.CompletedProcess:
    """Run a blocking ffmpeg/ffprobe command with a timeout."""
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def has_hevc_stream(ffprobe_path: str, path: Path) -> bool:
    """Return True if `path` is an `.mp4` container with an HEVC video stream."""
    if path.suffix.lower() != ".mp4":
        return False
    try:
        proc = _run(
            [
                ffprobe_path,
                "-v", "error",
                "-select_streams", "v:0",
                "-show_entries", "stream=codec_name",
                "-of", "csv=p=0",
                str(path),
            ],
            timeout=TRANSCODE_TIMEOUT_SECONDS,
        )
    except (subprocess.TimeoutExpired, OSError):
        return False
    if proc.returncode != 0:
        return False
    codec = proc.stdout.strip().lower()
    return codec in ("hevc", "hvc1", "hev1")


def transcode_hevc_to_h264(
    ffmpeg_path: str,
    ffprobe_path: str,
    source: str | Path,
    output: Optional[str | Path] = None,
) -> dict:
    """Transcode an HEVC `.mp4` to H.264, writing a separate output file.

    Returns a dict with structural fields:
      {"ok": bool, "source": str, "output": str|None, "skipped": bool,
       "reason": str, "duration_seconds": float|None}

    The original `source` is never modified or deleted. On any failure `ok` is
    False and `reason` carries a short description; the caller must NOT treat
    this as a transfer failure.
    """
    import time

    start = time.monotonic()
    result: dict = {
        "ok": False,
        "source": str(source),
        "output": None,
        "skipped": False,
        "reason": "",
        "duration_seconds": None,
    }

    if not is_enabled():
        result["skipped"] = True
        result["reason"] = "transcode disabled (MESHDROP_TRANSCODE_HEVC unset or ffmpeg/ffprobe missing)"
        result["duration_seconds"] = time.monotonic() - start
        return result

    src = Path(source)
    if not src.exists():
        result["reason"] = "source not found"
        result["duration_seconds"] = time.monotonic() - start
        return result

    if not has_hevc_stream(ffprobe_path, src):
        result["skipped"] = True
        result["reason"] = "not an HEVC mp4 (no hevc stream detected)"
        result["duration_seconds"] = time.monotonic() - start
        return result

    if output is None:
        output = src.with_name(src.stem + ".h264.mp4")
    out = Path(output)

    # Never overwrite an existing output to avoid clobbering a previous result.
    if out.exists():
        result["skipped"] = True
        result["reason"] = f"output already exists: {out}"
        result["duration_seconds"] = time.monotonic() - start
        return result

    # Copy codec for everything except video; re-encode video to H.264.
    cmd = [
        ffmpeg_path,
        "-y",
        "-i", str(src),
        "-c:v", "libx264",
        "-preset", "fast",
        "-crf", "22",
        "-c:a", "copy",
        "-c:s", "copy",
        "-movflags", "+faststart",
        str(out),
    ]
    try:
        proc = _run(cmd, timeout=TRANSCODE_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        result["reason"] = "ffmpeg timeout"
        result["duration_seconds"] = time.monotonic() - start
        # Clean up any partial output so it is not mistaken for a valid result.
        try:
            if out.exists():
                out.unlink()
        except OSError:
            pass
        return result
    except OSError as e:
        result["reason"] = f"ffmpeg launch failed: {e}"
        result["duration_seconds"] = time.monotonic() - start
        return result

    result["duration_seconds"] = time.monotonic() - start
    if proc.returncode != 0:
        result["reason"] = f"ffmpeg failed (exit {proc.returncode}): {(proc.stderr or '').strip()[:200]}"
        try:
            if out.exists():
                out.unlink()
        except OSError:
            pass
        return result

    result["ok"] = True
    result["output"] = str(out)
    result["reason"] = "transcoded"
    return result


async def transcode_hevc_to_h264_async(
    source: str | Path,
    output: Optional[str | Path] = None,
) -> dict:
    """Async wrapper: run the blocking transcode in the executor thread pool.

    Safe to call from an asyncio event loop without blocking it. Callers should
    treat a non-ok result as a non-fatal warning (logged, never failing the
    transfer).
    """
    loop = asyncio.get_running_loop()
    ffmpeg_path = shutil.which("ffmpeg")
    ffprobe_path = shutil.which("ffprobe")
    return await loop.run_in_executor(
        _executor,
        transcode_hevc_to_h264,
        ffmpeg_path,
        ffprobe_path,
        source,
        output,
    )
