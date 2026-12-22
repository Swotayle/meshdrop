"""Pairing token/code generation, TTL, and per-IP rate limiting (M1).

- Token: 128-bit urlsafe (secrets.token_urlsafe(16) -> 22 chars).
- Code: 6-digit numeric, unique across active pairings.
- TTL: PAIR_TTL_SECONDS env (default 180).
- Rate limit: max RATE_LIMIT_MAX code-redeem attempts per RATE_LIMIT_WINDOW
  seconds per client IP (sliding window); over -> 429.
"""

import os
import secrets
import threading
import time
from collections import defaultdict, deque

from server import db

TOKEN_BYTES = 16  # 128-bit
TTL_SECONDS = int(os.environ.get("PAIR_TTL_SECONDS", "180"))
RATE_LIMIT_MAX = int(os.environ.get("PAIR_RATE_MAX", "5"))
RATE_LIMIT_WINDOW = float(os.environ.get("PAIR_RATE_WINDOW", "60"))

_rate_lock = threading.Lock()
_attempts: dict[str, deque] = defaultdict(deque)


def generate_token() -> str:
    return secrets.token_urlsafe(TOKEN_BYTES)


def _generate_code() -> str:
    """6-digit code not colliding with an existing pairing row."""
    for _ in range(100):
        code = f"{secrets.randbelow(1_000_000):06d}"
        if db.get_pairing_by_code(code) is None:
            return code
    raise RuntimeError("6-digit code üretilemedi")


def create_pairing() -> dict:
    """Create a fresh pending pairing (token + code + expiry)."""
    token = generate_token()
    code = _generate_code()
    expires_at = time.time() + TTL_SECONDS
    db.insert_pairing(token, code, expires_at)
    return {"token": token, "code": code, "expires_at": expires_at}


def check_rate_limit(ip: str) -> bool:
    """Return True if this IP is within the rate limit (allowed)."""
    now = time.time()
    with _rate_lock:
        q = _attempts[ip]
        while q and q[0] <= now - RATE_LIMIT_WINDOW:
            q.popleft()
        return len(q) < RATE_LIMIT_MAX


def record_attempt(ip: str) -> None:
    with _rate_lock:
        _attempts[ip].append(time.time())


def clear_attempts(ip: str) -> None:
    with _rate_lock:
        _attempts.pop(ip, None)