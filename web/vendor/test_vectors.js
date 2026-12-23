#!/usr/bin/env node
/**
 * Validate Noise_XX protocol vectors (structural checks only).
 *
 * Reads protocol/vectors.json and verifies:
 * - All required fields present
 * - Base64 fields decode successfully
 * - Key sizes correct (32 bytes for X25519)
 * - Nonce is 12 bytes (4 zero + 8 LE counter)
 * - SAS code is 6 digits
 * - Ciphertext is non-empty
 *
 * Note: Full crypto validation (DH, SHA256, ChaCha20-Poly1305) is done in
 * Python tests (tests/test_vectors.py). This JS test is for structural
 * validation only. For browser-side crypto, see sodium-browser.js usage notes.
 *
 * Usage: node web/vendor/test_vectors.js
 */

const fs = require('fs');
const path = require('path');

console.log('Noise_XX vectors structural validation');

  // Load vectors
  const vectorsPath = path.join(__dirname, '..', '..', 'protocol', 'vectors.json');
  if (!fs.existsSync(vectorsPath)) {
    console.error('ERROR: protocol/vectors.json not found. Run Python tests first.');
    process.exit(1);
  }

  const vectors = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));

  let passed = 0;
  let failed = 0;

  function test(name, fn) {
    try {
      fn();
      console.log(`[PASS] ${name}`);
      passed++;
    } catch (err) {
      console.log(`[FAIL] ${name}`);
      console.log(`       ${err.message}`);
      failed++;
    }
  }

  // Helper: base64 decode (Node.js Buffer)
  function b64d(str) {
    return Buffer.from(str, 'base64');
  }

  // Test 1: Protocol name
  test('protocol_name decodes to Noise_XX_25519_ChaChaPoly_SHA256', () => {
    const actual = b64d(vectors.protocol_name).toString('utf8');
    const expected = 'Noise_XX_25519_ChaChaPoly_SHA256';
    if (actual !== expected) {
      throw new Error(`protocol_name is "${actual}", expected "${expected}"`);
    }
  });

  // Test 2: All required fields present
  test('all required fields present', () => {
    const required = ['protocol_name', 'server', 'client', 'dh', 'handshake_hash', 'sas_code', 'enc_key', 'test_plaintext', 'test_nonce', 'test_ciphertext'];
    for (const field of required) {
      if (!(field in vectors)) {
        throw new Error(`missing field: ${field}`);
      }
    }
    if (!('static' in vectors.server) || !('ephemeral' in vectors.server)) {
      throw new Error('server missing static or ephemeral');
    }
    if (!('static' in vectors.client) || !('ephemeral' in vectors.client)) {
      throw new Error('client missing static or ephemeral');
    }
    if (!('dh1' in vectors.dh) || !('dh2' in vectors.dh) || !('dh3' in vectors.dh)) {
      throw new Error('dh missing dh1, dh2, or dh3');
    }
  });

  // Test 3: Key sizes (32 bytes for X25519)
  test('all keys are 32 bytes (X25519)', () => {
    const checks = [
      ['server.static.priv', vectors.server.static.priv],
      ['server.static.pub', vectors.server.static.pub],
      ['server.ephemeral.priv', vectors.server.ephemeral.priv],
      ['server.ephemeral.pub', vectors.server.ephemeral.pub],
      ['client.static.priv', vectors.client.static.priv],
      ['client.static.pub', vectors.client.static.pub],
      ['client.ephemeral.priv', vectors.client.ephemeral.priv],
      ['client.ephemeral.pub', vectors.client.ephemeral.pub],
      ['dh.dh1', vectors.dh.dh1],
      ['dh.dh2', vectors.dh.dh2],
      ['dh.dh3', vectors.dh.dh3],
      ['enc_key', vectors.enc_key],
    ];

    for (const [name, b64] of checks) {
      const bytes = b64d(b64);
      if (bytes.length !== 32) {
        throw new Error(`${name} is ${bytes.length} bytes, expected 32`);
      }
    }
  });

  // Test 4: Handshake hash is 32 bytes (SHA256)
  test('handshake_hash is 32 bytes (SHA256)', () => {
    const hash = b64d(vectors.handshake_hash);
    if (hash.length !== 32) {
      throw new Error(`handshake_hash is ${hash.length} bytes, expected 32`);
    }
  });

  // Test 5: SAS code is 6 digits
  test('sas_code is exactly 6 digits', () => {
    if (!/^\d{6}$/.test(vectors.sas_code)) {
      throw new Error(`sas_code "${vectors.sas_code}" is not 6 digits`);
    }
  });

  // Test 6: Nonce is 12 bytes
  test('test_nonce is 12 bytes', () => {
    const nonce = b64d(vectors.test_nonce);
    if (nonce.length !== 12) {
      throw new Error(`test_nonce is ${nonce.length} bytes, expected 12`);
    }
    // First 4 bytes should be zero
    for (let i = 0; i < 4; i++) {
      if (nonce[i] !== 0) {
        throw new Error(`test_nonce[${i}] is ${nonce[i]}, expected 0`);
      }
    }
  });

  // Test 7: Ciphertext is non-empty
  test('test_ciphertext is non-empty', () => {
    const ct = b64d(vectors.test_ciphertext);
    if (ct.length === 0) {
      throw new Error('test_ciphertext is empty');
    }
  });

  // Test 8: Plaintext is non-empty
  test('test_plaintext is non-empty', () => {
    const pt = b64d(vectors.test_plaintext);
    if (pt.length === 0) {
      throw new Error('test_plaintext is empty');
    }
  });

  // Test 9: Transport fields present (M2.1)
  test('transport fields present', () => {
    const required = ['send_key', 'recv_key', 'transport_plaintext', 'transport_nonce', 'transport_ciphertext'];
    for (const field of required) {
      if (!(field in vectors)) {
        throw new Error(`missing field: ${field}`);
      }
    }
  });

  // Test 10: Split keys are 32 bytes (M2.1)
  test('split keys are 32 bytes', () => {
    const sendKey = b64d(vectors.send_key);
    const recvKey = b64d(vectors.recv_key);
    if (sendKey.length !== 32) {
      throw new Error(`send_key is ${sendKey.length} bytes, expected 32`);
    }
    if (recvKey.length !== 32) {
      throw new Error(`recv_key is ${recvKey.length} bytes, expected 32`);
    }
  });

  // Test 11: Transport nonce is 12 bytes (M2.1)
  test('transport_nonce is 12 bytes', () => {
    const nonce = b64d(vectors.transport_nonce);
    if (nonce.length !== 12) {
      throw new Error(`transport_nonce is ${nonce.length} bytes, expected 12`);
    }
    for (let i = 0; i < 4; i++) {
      if (nonce[i] !== 0) {
        throw new Error(`transport_nonce[${i}] is ${nonce[i]}, expected 0`);
      }
    }
  });

  // Summary
  console.log('\n' + '='.repeat(50));
  console.log(`Results: ${passed} passed, ${failed} failed`);
  console.log('='.repeat(50));
  console.log('\nNote: Full cryptographic validation (DH, SHA256, ChaCha20-Poly1305)');
  console.log('is performed in Python tests: python -m unittest tests.test_vectors');
  console.log('\nFor browser-side crypto, load sodium-browser.js and use:');
  console.log('  sodium.ready.then(() => { ... use sodium.crypto_* functions ... });');

  if (failed > 0) {
    process.exit(1);
  }