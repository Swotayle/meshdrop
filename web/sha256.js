/*! MeshDrop M3.0a — Incremental SHA-256 (FIPS 180-4)
 *
 * Pure-JS, zero-dependency streaming SHA-256.
 *   - update(uint8Array) — feed data chunk-by-chunk (e.g. 64 KB file chunks)
 *   - digest() / digestHex() — finalize
 *   - static sha256Bytes / sha256Hex — one-shot convenience
 *
 * Works as a classic <script> (window.Sha256) and as a CommonJS module
 * (require('./sha256.js').Sha256) for Node-based testing.
 */

(function (root, factory) {
  'use strict';
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    var api = factory();
    root.Sha256 = api.Sha256;
    root.sha256Bytes = api.sha256Bytes;
    root.sha256Hex = api.sha256Hex;
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // First 32 bits of the fractional parts of the cube roots of the first 64 primes.
  var K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7,
    0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6,
    0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc,
    0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351,
    0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e,
    0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70,
    0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585,
    0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c,
    0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814,
    0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2
  ]);

  // Initial hash values (first 32 bits of fractional parts of square roots of first 8 primes).
  var H0 = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);

  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

  function Sha256() {
    this._h = new Uint32Array(H0);
    this._buffer = new Uint8Array(64);
    this._bufferLen = 0;
    this._byteCount = 0;
  }

  Sha256.prototype._compress = function (data) {
    // data: Uint8Array of exactly 64 bytes (one 512-bit block)
    var w = new Uint32Array(64);
    for (var i = 0; i < 16; i++) {
      w[i] = (data[i * 4] << 24) | (data[i * 4 + 1] << 16) |
             (data[i * 4 + 2] << 8) | data[i * 4 + 3];
    }
    for (i = 16; i < 64; i++) {
      var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }

    var a = this._h[0], b = this._h[1], c = this._h[2], d = this._h[3];
    var e = this._h[4], f = this._h[5], g = this._h[6], h = this._h[7];

    for (i = 0; i < 64; i++) {
      var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      var ch = (e & f) ^ (~e & g);
      var temp1 = (h + S1 + ch + K[i] + w[i]) | 0;
      var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      var maj = (a & b) ^ (a & c) ^ (b & c);
      var temp2 = (S0 + maj) | 0;

      h = g; g = f; f = e; e = (d + temp1) | 0;
      d = c; c = b; b = a; a = (temp1 + temp2) | 0;
    }

    this._h[0] = (this._h[0] + a) | 0;
    this._h[1] = (this._h[1] + b) | 0;
    this._h[2] = (this._h[2] + c) | 0;
    this._h[3] = (this._h[3] + d) | 0;
    this._h[4] = (this._h[4] + e) | 0;
    this._h[5] = (this._h[5] + f) | 0;
    this._h[6] = (this._h[6] + g) | 0;
    this._h[7] = (this._h[7] + h) | 0;
  };

  Sha256.prototype.update = function (data) {
    // data: Uint8Array (or ArrayBuffer / array-like)
    var bytes = new Uint8Array(data);
    var i = 0;
    var len = bytes.length;
    while (i < len) {
      var need = 64 - this._bufferLen;
      var take = need < len - i ? need : len - i;
      this._buffer.set(bytes.subarray(i, i + take), this._bufferLen);
      this._bufferLen += take;
      i += take;
      if (this._bufferLen === 64) {
        this._compress(this._buffer);
        this._byteCount += 64;
        this._bufferLen = 0;
      }
    }
    return this;
  };

  Sha256.prototype.digest = function () {
    var bitLen = (this._byteCount + this._bufferLen) * 8;

    // Append the single '1' bit (0x80 byte).
    this._buffer[this._bufferLen] = 0x80;
    this._bufferLen += 1;

    // If there isn't room for the 8-byte length, zero-pad to end of block,
    // compress, and start a fresh block.
    if (this._bufferLen > 56) {
      while (this._bufferLen < 64) {
        this._buffer[this._bufferLen] = 0;
        this._bufferLen += 1;
      }
      this._compress(this._buffer);
      this._byteCount += 64;
      this._bufferLen = 0;
    }

    // Zero-pad up to the length field.
    while (this._bufferLen < 56) {
      this._buffer[this._bufferLen] = 0;
      this._bufferLen += 1;
    }

    // Append 64-bit big-endian bit length.
    var view = new DataView(this._buffer.buffer);
    view.setUint32(56, bitLen / 0x100000000, false); // high word (0 for realistic sizes)
    view.setUint32(60, bitLen >>> 0, false);          // low word
    this._compress(this._buffer);

    var out = new Uint8Array(32);
    var outView = new DataView(out.buffer);
    for (var i = 0; i < 8; i++) {
      outView.setUint32(i * 4, this._h[i], false);
    }
    return out;
  };

  Sha256.prototype.digestHex = function () {
    var d = this.digest();
    var hex = '';
    for (var i = 0; i < d.length; i++) {
      hex += (d[i] < 16 ? '0' : '') + d[i].toString(16);
    }
    return hex;
  };

  // One-shot convenience (matches the non-incremental sha256Bytes already in pair.js).
  function sha256Bytes(bytes) {
    return new Sha256().update(bytes).digest();
  }

  function sha256Hex(bytes) {
    return new Sha256().update(bytes).digestHex();
  }

  return {
    Sha256: Sha256,
    sha256Bytes: sha256Bytes,
    sha256Hex: sha256Hex
  };
});
