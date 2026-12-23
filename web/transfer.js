/*! MeshDrop M3.0a — File transfer over the M2 encrypted channel
 *
 * Pure-JS, zero-dependency transfer logic (no UI, no /api/files — those come in M3.0b).
 * Runs in the browser (classic <script>, depends on window.Sha256 from web/sha256.js)
 * and under Node (require) for testing.
 *
 * Message schemas (JSON frames over the already-encrypted WebSocket):
 *
 *   offer   {type:"offer", transfer_id, file_name, file_size, chunk_count, sha256, mime_type, ts}
 *   accept  {type:"accept", transfer_id}
 *   reject  {type:"reject", transfer_id, reason}
 *   chunk   {type:"chunk", transfer_id, index, data, sha256}   // data = base64 chunk bytes
 *   complete{type:"complete", transfer_id}
 *   abort   {type:"abort", transfer_id, reason}
 *
 * State machine (per transfer):
 *   idle -> offering (sender) / receiving (receiver) -> transferring
 *                                          -> completed / aborted / failed
 */

(function (root, factory) {
  'use strict';
  if (typeof module === 'object' && module.exports) {
    var sha = require('./sha256.js');
    module.exports = factory(sha.Sha256 || sha);
  } else {
    var api = factory(root.Sha256 && (root.Sha256.Sha256 || root.Sha256));
    root.Transfer = api.Transfer;
    Object.keys(api).forEach(function (k) {
      if (k !== 'Transfer') root.Transfer[k] = api[k];
    });
    root.Transfer.Transfer = api.Transfer;
  }
})(typeof self !== 'undefined' ? self : this, function (Sha256) {
  'use strict';

  if (!Sha256) {
    throw new Error('Transfer requires Sha256 (web/sha256.js)');
  }

  var CHUNK_SIZE = 65536; // 64 KB

  var TYPE_OFFER = 'offer';
  var TYPE_ACCEPT = 'accept';
  var TYPE_REJECT = 'reject';
  var TYPE_CHUNK = 'chunk';
  var TYPE_COMPLETE = 'complete';
  var TYPE_ABORT = 'abort';

  var STATE_IDLE = 'idle';
  var STATE_OFFERING = 'offering';
  var STATE_RECEIVING = 'receiving';
  var STATE_TRANSFERRING = 'transferring';
  var STATE_COMPLETED = 'completed';
  var STATE_ABORTED = 'aborted';
  var STATE_FAILED = 'failed';

  function uuid() {
    // uuid v4 (random) — matches web/pair.js style without crypto.randomUUID on http.
    var b = (typeof crypto !== 'undefined' && crypto.getRandomValues)
      ? crypto.getRandomValues(new Uint8Array(16))
      : (function () {
          var out = new Uint8Array(16);
          for (var i = 0; i < 16; i++) out[i] = Math.floor(Math.random() * 256);
          return out;
        })();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    var hex = [];
    for (var i = 0; i < 16; i++) hex.push((b[i] < 16 ? '0' : '') + b[i].toString(16));
    return hex.slice(0, 8).join('') + '-' + hex.slice(8, 12).join('') + '-' +
           hex.slice(12, 16).join('') + '-' + hex.slice(16, 20).join('') + '-' +
           hex.slice(20).join('');
  }

  function base64Encode(bytes) {
    if (typeof btoa !== 'undefined') {
      var bin = '';
      for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin);
    }
    // Node fallback
    return Buffer.from(bytes).toString('base64');
  }

  function base64Decode(str) {
    if (typeof atob !== 'undefined') {
      var bin = atob(str);
      var bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return bytes;
    }
    return new Uint8Array(Buffer.from(str, 'base64'));
  }

  function sha256HexOf(bytes) {
    return new Sha256().update(bytes).digestHex();
  }

  // ---------------------------------------------------------------- Transfer

  /**
   * Transfer — one file transfer over the encrypted channel.
   *
   * opts:
   *   onSend   (msg)  — callback to transmit a JSON frame over the WebSocket (required)
   *   onProgress(loaded, total) — optional progress reporter
   *   onComplete(result) — optional; result = {transfer_id, file_name, file_size, data: Uint8Array}
   *   onError(err) — optional error reporter
   */
  function Transfer(opts) {
    opts = opts || {};
    if (!opts.onSend) throw new Error('Transfer requires opts.onSend');
    this._onSend = opts.onSend;
    this._onProgress = opts.onProgress || null;
    this._onComplete = opts.onComplete || null;
    this._onError = opts.onError || null;

    this.state = STATE_IDLE;
    this.transfer_id = null;
    this.direction = null; // 'send' | 'recv'
    this.file_name = null;
    this.file_size = 0;
    this.chunk_count = 0;
    this.sha256 = null;
    this.mime_type = null;
    this.ts = 0;

    // Receiver-side reassembly
    this._chunks = {};      // index -> Uint8Array
    this._received = 0;     // count of chunks received
    this._hash = null;      // incremental Sha256 over reassembled bytes

    // Sender-side iteration
    this._nextIndex = 0;
    this._source = null;    // Uint8Array being sent
    this._sentComplete = false;
  }

  Transfer.prototype._fail = function (err) {
    this.state = STATE_FAILED;
    if (this._onError) this._onError(err);
    return err;
  };

  Transfer.prototype._transition = function (next) {
    this.state = next;
  };

  // ---------------------------------------------------------------- Sender API

  /**
   * createOffer(file) — begin sending `file` (Uint8Array + optional .name/.mimeType).
   * Returns the offer frame; caller should send it via the WebSocket (onSend is NOT auto-called
   * here so the caller can add framing/auth, but we provide sendOffer() convenience).
   */
  Transfer.prototype.createOffer = function (file) {
    if (this.state !== STATE_IDLE) {
      return this._fail(new Error('offer in state ' + this.state));
    }
    var data = file.data || file;
    if (!(data instanceof Uint8Array)) {
      data = new Uint8Array(data);
    }
    this.direction = 'send';
    this.file_name = file.name || 'unknown';
    this.file_size = data.length;
    this.mime_type = file.mimeType || file.type || 'application/octet-stream';
    this.ts = Date.now();
    this._source = data;
    this._nextIndex = 0;
    this._sentComplete = false;

    this.chunk_count = Math.ceil(data.length / CHUNK_SIZE) || 1;
    this.sha256 = sha256HexOf(data);
    this.transfer_id = uuid();

    this._transition(STATE_OFFERING);
    return {
      type: TYPE_OFFER,
      transfer_id: this.transfer_id,
      file_name: this.file_name,
      file_size: this.file_size,
      chunk_count: this.chunk_count,
      sha256: this.sha256,
      mime_type: this.mime_type,
      ts: this.ts
    };
  };

  Transfer.prototype.sendOffer = function (file) {
    var frame = this.createOffer(file);
    if (frame) this._onSend(frame);
    return frame;
  };

  /**
   * sendNextChunk() — transmit the next chunk (sender). Returns the chunk frame or null when done.
   * Call repeatedly until it returns null, or use it as a pump driven by backpressure.
   */
  Transfer.prototype.sendNextChunk = function () {
    if (this.direction !== 'send') {
      return this._fail(new Error('sendNextChunk in direction ' + this.direction));
    }
    if (this.state === STATE_COMPLETED || this.state === STATE_ABORTED) {
      return null;
    }
    if (this.state === STATE_OFFERING) {
      // Wait for accept before streaming chunks.
      return null;
    }
    if (this.state !== STATE_TRANSFERRING) {
      return this._fail(new Error('sendNextChunk in state ' + this.state));
    }

    if (this._nextIndex >= this.chunk_count) {
      if (!this._sentComplete) {
        this._sentComplete = true;
        this._transition(STATE_COMPLETED);
        var complete = {
          type: TYPE_COMPLETE,
          transfer_id: this.transfer_id
        };
        this._onSend(complete);
        if (this._onComplete) {
          this._onComplete({
            transfer_id: this.transfer_id,
            file_name: this.file_name,
            file_size: this.file_size,
            data: this._source
          });
        }
      }
      return null;
    }

    var index = this._nextIndex++;
    var start = index * CHUNK_SIZE;
    var end = Math.min(start + CHUNK_SIZE, this.file_size);
    var chunkBytes = this._source.subarray(start, end);
    var frame = {
      type: TYPE_CHUNK,
      transfer_id: this.transfer_id,
      index: index,
      data: base64Encode(chunkBytes),
      sha256: sha256HexOf(chunkBytes)
    };
    this._onSend(frame);
    if (this._onProgress) this._onProgress(index + 1, this.chunk_count);
    return frame;
  };

  Transfer.prototype.sendAll = function () {
    // Pump all chunks synchronously (backpressure ignored — fine for in-memory tests).
    while (this.sendNextChunk() !== null) {
      // continue
    }
  };

  // ---------------------------------------------------------------- Receiver API

  Transfer.prototype.onOffer = function (msg) {
    if (this.state !== STATE_IDLE) {
      return this._fail(new Error('onOffer in state ' + this.state));
    }
    this.direction = 'recv';
    this.transfer_id = msg.transfer_id;
    this.file_name = msg.file_name;
    this.file_size = msg.file_size;
    this.chunk_count = msg.chunk_count;
    this.sha256 = msg.sha256;
    this.mime_type = msg.mime_type;
    this.ts = msg.ts;
    this._chunks = {};
    this._received = 0;
    this._hash = new Sha256();
    this._transition(STATE_RECEIVING);
    return {
      type: TYPE_ACCEPT,
      transfer_id: this.transfer_id
    };
  };

  Transfer.prototype.accept = function () {
    var accept = { type: TYPE_ACCEPT, transfer_id: this.transfer_id };
    var sent = this._onSend(accept);
    if (sent === false) {
      return null;
    }
    this._transition(STATE_TRANSFERRING);
    return accept;
  };

  Transfer.prototype.reject = function (reason) {
    var frame = { type: TYPE_REJECT, transfer_id: this.transfer_id, reason: reason };
    this._onSend(frame);
    this._transition(STATE_ABORTED);
    if (this._onError) this._onError(new Error(reason || 'rejected'));
    return frame;
  };

  Transfer.prototype.onChunk = function (msg) {
    if (this.direction !== 'recv') {
      return this._fail(new Error('onChunk in direction ' + this.direction));
    }
    if (this.state !== STATE_RECEIVING && this.state !== STATE_TRANSFERRING) {
      return this._fail(new Error('onChunk in state ' + this.state));
    }
    if (msg.transfer_id !== this.transfer_id) {
      return this._fail(new Error('chunk transfer_id mismatch'));
    }

    var index = msg.index;
    if (typeof index !== 'number' || index < 0 || index >= this.chunk_count) {
      return this._fail(new Error('chunk index out of range: ' + index));
    }
    if (this._chunks[index] !== undefined) {
      return this._fail(new Error('duplicate chunk index: ' + index));
    }

    var bytes = base64Decode(msg.data);
    // Per-chunk hash verification.
    if (msg.sha256 && sha256HexOf(bytes) !== msg.sha256) {
      return this._fail(new Error('chunk hash mismatch at index ' + index));
    }

    this._chunks[index] = bytes;
    this._received += 1;
    this._hash.update(bytes);
    if (this._onProgress) this._onProgress(this._received, this.chunk_count);

    this._transition(STATE_TRANSFERRING);

    // Auto-complete when all chunks are in hand (in-order check happens in onComplete).
    if (this._received === this.chunk_count) {
      this._finalize();
    }
    return { ok: true, index: index };
  };

  Transfer.prototype._finalize = function () {
    if (this.state === STATE_COMPLETED || this.state === STATE_ABORTED) {
      return;
    }
    if (!this._hash) {
      return this._fail(new Error('no handshake state (onOffer not called)'));
    }
    // Reassemble in order and validate size + overall hash.
    var chunks = [];
    for (var i = 0; i < this.chunk_count; i++) {
      if (this._chunks[i] === undefined) {
        return this._fail(new Error('missing chunk index ' + i));
      }
      chunks.push(this._chunks[i]);
    }
    var total = 0;
    for (i = 0; i < chunks.length; i++) total += chunks[i].length;
    if (total !== this.file_size) {
      return this._fail(new Error('reassembled size ' + total + ' !== expected ' + this.file_size));
    }

    var data = new Uint8Array(total);
    var off = 0;
    for (i = 0; i < chunks.length; i++) {
      data.set(chunks[i], off);
      off += chunks[i].length;
    }

    var digest = this._hash.digestHex();
    if (digest !== this.sha256) {
      return this._fail(new Error('overall SHA-256 mismatch: got ' + digest + ' expected ' + this.sha256));
    }

    this._transition(STATE_COMPLETED);
    var result = {
      transfer_id: this.transfer_id,
      file_name: this.file_name,
      file_size: this.file_size,
      data: data,
      sha256: digest
    };
    if (this._onComplete) this._onComplete(result);
    return result;
  };

  Transfer.prototype.onComplete = function (msg) {
    // Receiver got the sender's complete signal — finalize reassembly.
    if (msg.transfer_id !== this.transfer_id) {
      return this._fail(new Error('complete transfer_id mismatch'));
    }
    return this._finalize();
  };

  Transfer.prototype.abort = function (reason) {
    var frame = { type: TYPE_ABORT, transfer_id: this.transfer_id, reason: reason };
    this._onSend(frame);
    this._transition(STATE_ABORTED);
    if (this._onError) this._onError(new Error(reason || 'aborted'));
    return frame;
  };

  Transfer.prototype.onAbort = function (msg) {
    this._transition(STATE_ABORTED);
    if (this._onError) this._onError(new Error(msg.reason || 'peer aborted'));
  };

  // ---------------------------------------------------------------- Exports

  return {
    Transfer: Transfer,
    CHUNK_SIZE: CHUNK_SIZE,
    TYPE_OFFER: TYPE_OFFER,
    TYPE_ACCEPT: TYPE_ACCEPT,
    TYPE_REJECT: TYPE_REJECT,
    TYPE_CHUNK: TYPE_CHUNK,
    TYPE_COMPLETE: TYPE_COMPLETE,
    TYPE_ABORT: TYPE_ABORT,
    STATE_IDLE: STATE_IDLE,
    STATE_OFFERING: STATE_OFFERING,
    STATE_RECEIVING: STATE_RECEIVING,
    STATE_TRANSFERRING: STATE_TRANSFERRING,
    STATE_COMPLETED: STATE_COMPLETED,
    STATE_ABORTED: STATE_ABORTED,
    STATE_FAILED: STATE_FAILED,
    uuid: uuid
  };
});
