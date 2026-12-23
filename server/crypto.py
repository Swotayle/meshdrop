"""Noise_XX crypto primitives for M2 transport layer.

Implements:
- X25519 keypair generation
- Diffie-Hellman agreement (dh1, dh2, dh3)
- SHA256 transcript hashing
- SAS (Short Authentication String) derivation
- ChaCha20-Poly1305 IETF encrypt/decrypt (12-byte nonce: 4 zero + 8 LE counter)
"""

import hashlib
from typing import Tuple

import nacl.bindings
import nacl.utils


def generate_keypair() -> Tuple[bytes, bytes]:
    """Generate X25519 keypair. Returns (private_key, public_key)."""
    private = nacl.utils.random(32)
    public = nacl.bindings.crypto_scalarmult_base(private)
    return private, public


def dh(private: bytes, public: bytes) -> bytes:
    """X25519 Diffie-Hellman."""
    return nacl.bindings.crypto_scalarmult(private, public)


def compute_handshake_hash(
    protocol_name: bytes,
    client_eph_pub: bytes,
    server_eph_pub: bytes,
    server_static_pub: bytes,
    client_static_pub: bytes,
) -> bytes:
    """Compute SHA256 handshake transcript hash.

    Simplified for M2: hash(protocol_name || client_eph || server_eph || server_static || client_static)
    """
    data = protocol_name + client_eph_pub + server_eph_pub + server_static_pub + client_static_pub
    return hashlib.sha256(data).digest()


def derive_sas(transcript_hash: bytes) -> str:
    """Derive 6-digit SAS code from first 3 bytes of transcript hash.

    Returns zero-padded 6-digit string (e.g., "000123").
    """
    first3 = transcript_hash[:3]
    num = int.from_bytes(first3, "big") % 1000000
    return f"{num:06d}"


def derive_enc_key(transcript_hash: bytes) -> bytes:
    """Derive encryption key from handshake hash (simplified KDF)."""
    return hashlib.sha256(transcript_hash + b"enc").digest()


def derive_split_keys(transcript_hash: bytes) -> tuple[bytes, bytes]:
    """Derive separate send/receive keys from transcript hash.

    Returns (send_key, recv_key).
    Initiator (client) uses send_key to encrypt, recv_key to decrypt.
    Responder (server) uses recv_key to decrypt, send_key to encrypt.
    """
    send_key = hashlib.sha256(transcript_hash + b"send").digest()
    recv_key = hashlib.sha256(transcript_hash + b"recv").digest()
    return send_key, recv_key


def make_nonce(counter: int) -> bytes:
    """Create 12-byte ChaCha20-Poly1305 IETF nonce.

    Format: 4 zero bytes + 8-byte little-endian counter.
    """
    return b"\x00\x00\x00\x00" + counter.to_bytes(8, "little")


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """ChaCha20-Poly1305 IETF encrypt."""
    return nacl.bindings.crypto_aead_chacha20poly1305_ietf_encrypt(plaintext, aad, nonce, key)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """ChaCha20-Poly1305 IETF decrypt."""
    return nacl.bindings.crypto_aead_chacha20poly1305_ietf_decrypt(ciphertext, aad, nonce, key)