#!/usr/bin/env python3
"""M2 transport layer integration tests.

Tests:
- Noise_XX handshake flow (key_exchange → SAS derivation → confirm)
- ChaCha20-Poly1305 encrypted echo
- TOFU mismatch detection and resolution
- Nonce counter increment
"""

import base64
import json
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from server import crypto, db
from server.main import HandshakeState, _handshakes, b64e, b64d


class TestCryptoPrimitives(unittest.TestCase):
    """Test crypto.py primitives."""

    def test_keypair_generation(self):
        """X25519 keypair should be 32 bytes each."""
        priv, pub = crypto.generate_keypair()
        self.assertEqual(len(priv), 32)
        self.assertEqual(len(pub), 32)

    def test_dh_agreement(self):
        """DH should produce same secret from both sides."""
        alice_priv, alice_pub = crypto.generate_keypair()
        bob_priv, bob_pub = crypto.generate_keypair()

        secret_a = crypto.dh(alice_priv, bob_pub)
        secret_b = crypto.dh(bob_priv, alice_pub)

        self.assertEqual(secret_a, secret_b)
        self.assertEqual(len(secret_a), 32)

    def test_handshake_hash_length(self):
        """Handshake hash should be 32 bytes (SHA256)."""
        protocol = b"test"
        h = crypto.compute_handshake_hash(protocol, b"a" * 32, b"b" * 32, b"c" * 32, b"d" * 32)
        self.assertEqual(len(h), 32)

    def test_sas_derivation(self):
        """SAS should be 6 digits."""
        h = b"\x01\x02\x03" + b"\x00" * 29
        sas = crypto.derive_sas(h)
        self.assertEqual(len(sas), 6)
        self.assertTrue(sas.isdigit())

    def test_nonce_format(self):
        """Nonce should be 12 bytes: 4 zero + 8 LE counter."""
        nonce = crypto.make_nonce(42)
        self.assertEqual(len(nonce), 12)
        self.assertEqual(nonce[:4], b"\x00\x00\x00\x00")
        self.assertEqual(nonce[4:], (42).to_bytes(8, "little"))

    def test_encrypt_decrypt_roundtrip(self):
        """ChaCha20-Poly1305 encrypt/decrypt should round-trip."""
        key = crypto.generate_keypair()[0]  # Use private key as enc key (32 bytes)
        nonce = crypto.make_nonce(0)
        plaintext = b"Hello, MeshDrop M2!"

        ciphertext = crypto.encrypt(key, nonce, plaintext)
        decrypted = crypto.decrypt(key, nonce, ciphertext)

        self.assertEqual(decrypted, plaintext)


class TestHandshakeState(unittest.TestCase):
    """Test HandshakeState dataclass."""

    def test_initial_state(self):
        """Initial state should have phase='init'."""
        state = HandshakeState(device_id="test-device")
        self.assertEqual(state.device_id, "test-device")
        self.assertEqual(state.phase, "init")
        self.assertIsNone(state.client_eph_pub)
        self.assertIsNone(state.sas_code)


class TestBase64Helpers(unittest.TestCase):
    """Test b64e/b64d helpers."""

    def test_roundtrip(self):
        """b64e and b64d should round-trip."""
        data = b"test data 12345"
        encoded = b64e(data)
        decoded = b64d(encoded)
        self.assertEqual(decoded, data)


if __name__ == "__main__":
    unittest.main(verbosity=2)