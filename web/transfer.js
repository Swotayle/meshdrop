/*! MeshDrop M4.1+ — File transfer over the M2 encrypted channel
 *
 * Pure-JS, zero-dependency transfer logic (no UI, no /api/files).
 * Runs in the browser (classic <script>, depends on window.Sha256 from web/sha256.js)
 * and under Node (require) for testing.
 *
 * M4 changes vs M3:
 *   - Sender streams the file instead of file.arrayBuffer() (whole file in RAM):
 *     File.slice(64 KB) loop / Uint8Array subarray, incremental SHA-256.
 *   - Receiver does not accumulate all chunks in RAM: pluggable Sink
 *     (MemorySink default for Node/tests; IndexedDbSink / PartialFileSink for browser).
 *   - ACK / backpressure window (in-flight <= window && bufferedAmount < threshold).
 *   - Resume frames: file_ack / file_resume / file_resume_info.
 *   - Hash-mismatch => .invalid (not delivered), visible error, sink cleanup.
 *
 * Message schemas (JSON frames over the already-encrypted WebSocket):
 *
 *   offer      {type:"offer", transfer_id, file_name, file_size, chunk_count,
 *               sha256, mime_type, ts, supports:["ack","resume"]?}
 *   accept     {type:"accept", transfer_id}
 *   reject     {type:"reject", transfer_id, reason}
 *   chunk      {type:"chunk", transfer_id, index, data, sha256}   // data = base64
 *   complete   {type:"complete", transfer_id}
 *   abort      {type:"abort", transfer_id, reason}
 *   file_ack   {type:"file_ack", transfer_id, index}              // M4: ack <= index
 *   file_resume{type:"file_resume", transfer_id, received:[bool]} // M4: receiver bitmap
 *   file_resume_info{type:"file_resume_info", transfer_id,
 *                     missing:[index]}                            // M4: missing indexes
 *
 * State machine (per transfer):
 *   idle -> offering (sender) / receiving (receiver) -> transferring
 *                                          -> completed / aborted / failed / invalid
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
  // Hash the source with larger reads than the network frames. Small sequential
  // Blob reads add substantial per-read overhead on mobile browsers.
  var HASH_READ_SIZE = 1024 * 1024; // 1 MB

  var TYPE_OFFER = 'offer';
  var TYPE_ACCEPT = 'accept';
  var TYPE_REJECT = 'reject';
  var TYPE_CHUNK = 'chunk';
  var TYPE_COMPLETE = 'complete';
  var TYPE_ABORT = 'abort';
  var TYPE_FILE_ACK = 'file_ack';
  var TYPE_FILE_RESUME = 'file_resume';
  var TYPE_FILE_RESUME_INFO = 'file_resume_info';

  var STATE_IDLE = 'idle';
  var STATE_OFFERING = 'offering';
  var STATE_RECEIVING = 'receiving';
  var STATE_TRANSFERRING = 'transferring';
  var STATE_COMPLETED = 'completed';
  var STATE_ABORTED = 'aborted';
  var STATE_FAILED = 'failed';
  var STATE_INVALID = 'invalid';

  var DEFAULT_WINDOW = 8;
  var DEFAULT_BUFFERED_AMOUNT_THRESHOLD = 1048576; // 1 MB

  function uuid() {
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

  // Lightweight timing marks for diagnosing video-transfer wait times.
  // Emits console lines like: [M4-timing] offer_sha256=1234ms
  function _mark(label, start) {
    if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
      var ms = (performance.now() - start).toFixed(0);
      console.log('[M4-timing] ' + label + '=' + ms + 'ms');
    }
  }

  function base64Encode(bytes) {
    if (typeof btoa !== 'undefined') {
      var bin = '';
      for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin);
    }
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

  // ---------------------------------------------------------------- Sink arayüzü (M4)
  function Sink() {}
  Sink.prototype.open = function (meta) {};
  Sink.prototype.write = function (index, bytes) {};
  Sink.prototype.readAll = function () { return null; };
  Sink.prototype.clear = function () {};
  Sink.prototype.has = function (index) { return false; };
  Sink.prototype.bitmap = function () { return []; };

  function MemorySink() {
    Sink.call(this);
    this._chunks = {};
    this._meta = null;
  }
  MemorySink.prototype = Object.create(Sink.prototype);
  MemorySink.prototype.open = function (meta) {
    this._meta = meta;
    this._chunks = {};
  };
  MemorySink.prototype.write = function (index, bytes) {
    this._chunks[index] = bytes;
  };
  MemorySink.prototype.readAll = function () {
    var count = this._meta && this._meta.chunk_count || 0;
    var chunks = [];
    for (var i = 0; i < count; i++) {
      if (this._chunks[i] === undefined) return null;
      chunks.push(this._chunks[i]);
    }
    var total = 0;
    for (var i = 0; i < chunks.length; i++) total += chunks[i].length;
    var data = new Uint8Array(total);
    var off = 0;
    for (var i = 0; i < chunks.length; i++) { data.set(chunks[i], off); off += chunks[i].length; }
    return data;
  };
  MemorySink.prototype.clear = function () { this._chunks = {}; this._meta = null; };
  MemorySink.prototype.has = function (index) { return this._chunks[index] !== undefined; };
  MemorySink.prototype.bitmap = function () {
    var count = this._meta && this._meta.chunk_count || 0;
    var b = [];
    for (var i = 0; i < count; i++) b.push(this._chunks[i] !== undefined);
    return b;
  };

  function IndexedDbSink() {
    Sink.call(this);
    this._db = null;
    this._openPromise = null;
    this._pendingWrites = [];
    this._name = 'MeshDropTransfer';
    this._store = 'chunks';
    this._transferId = 'default';
  }
  IndexedDbSink.prototype = Object.create(Sink.prototype);
  IndexedDbSink.prototype._ensureDb = function () {
    if (this._db) return Promise.resolve(this._db);
    if (this._openPromise) return this._openPromise;
    return this.open({ transfer_id: this._transferId }).then(function () { return this._db; }.bind(this));
  };
  IndexedDbSink.prototype._tx = function (mode) {
    return this._db.transaction([this._store], mode).objectStore(this._store);
  };
  IndexedDbSink.prototype._key = function (index) {
    return this._transferId + ':' + String(index);
  };
  IndexedDbSink.prototype.open = function (meta) {
    var self = this;
    if (meta && meta.transfer_id) self._transferId = String(meta.transferId || meta.transfer_id);
    if (self._db) return Promise.resolve(meta);
    self._openPromise = new Promise(function (resolve, reject) {
      if (typeof indexedDB === 'undefined') { reject(new Error('IndexedDB yok')); return; }
      var req = indexedDB.open(self._name, 1);
      req.onupgradeneeded = function () {
        var db = req.result;
        if (!db.objectStoreNames.contains(self._store)) db.createObjectStore(self._store, { keyPath: 'id' });
      };
      req.onsuccess = function () { self._db = req.result; resolve(meta); };
      req.onerror = function () { reject(req.error); };
    });
    return self._openPromise;
  };
  // --- write batching: accumulate chunk writes, flush in a single IDB transaction
  IndexedDbSink.prototype._writeQueue = null;
  IndexedDbSink.prototype._writeTimer = null;
  IndexedDbSink.prototype._flushMs = 50; // flush batch every 50 ms or when queue reaches 16 chunks
  IndexedDbSink.prototype._flushMax = 16;
  IndexedDbSink.prototype.write = function (index, bytes) {
    var self = this;
    if (!self._writeQueue) self._writeQueue = [];
    self._writeQueue.push({ index: index, bytes: bytes });
    var p = new Promise(function (resolve, reject) {
      self._writeQueue[self._writeQueue.length - 1]._resolve = resolve;
      self._writeQueue[self._writeQueue.length - 1]._reject = reject;
    });
    self._pendingWrites.push(p);
    var cleanup = function () {
      var idx = self._pendingWrites.indexOf(p);
      if (idx !== -1) self._pendingWrites.splice(idx, 1);
    };
    p.then(cleanup, cleanup);
    self._scheduleFlush();
    return p;
  };
  IndexedDbSink.prototype._scheduleFlush = function () {
    var self = this;
    if (self._writeTimer) return;
    if (self._writeQueue && self._writeQueue.length >= self._flushMax) {
      self._flushWrites();
      return;
    }
    self._writeTimer = setTimeout(function () {
      self._writeTimer = null;
      self._flushWrites();
    }, self._flushMs);
  };
  IndexedDbSink.prototype._flushWrites = function () {
    var self = this;
    if (!self._writeQueue || self._writeQueue.length === 0) return;
    var batch = self._writeQueue;
    self._writeQueue = [];
    self._writeTimer = null;
    var _idbStart = (typeof performance !== 'undefined' && typeof performance.now === 'function') ? performance.now() : 0;
    self._ensureDb().then(function () {
      return new Promise(function (resolve, reject) {
        try {
          var tx = self._db.transaction([self._store], 'readwrite');
          var store = tx.objectStore(self._store);
          for (var i = 0; i < batch.length; i++) {
            var entry = batch[i];
            store.put({
              id: self._key(entry.index),
              transfer_id: self._transferId,
              index: entry.index,
              data: entry.bytes
            });
          }
          tx.oncomplete = function () {
            var _idbMs = (typeof performance !== 'undefined' && typeof performance.now === 'function')
              ? (performance.now() - _idbStart).toFixed(0) : '?';
            console.log('[M4-timing] idb_batch_write=' + _idbMs + 'ms chunks=' + batch.length);
            for (var i = 0; i < batch.length; i++) {
              if (batch[i]._resolve) batch[i]._resolve();
            }
            resolve();
          };
          tx.onerror = function () {
            var err = tx.error || new Error('IndexedDB batch write error');
            for (var i = 0; i < batch.length; i++) {
              if (batch[i]._reject) batch[i]._reject(err);
            }
            reject(err);
          };
          tx.onabort = function () {
            var err = tx.error || new Error('IndexedDB batch write aborted');
            for (var i = 0; i < batch.length; i++) {
              if (batch[i]._reject) batch[i]._reject(err);
            }
            reject(err);
          };
        } catch (e) {
          for (var i = 0; i < batch.length; i++) {
            if (batch[i]._reject) batch[i]._reject(e);
          }
          reject(e);
        }
      });
    }).catch(function (e) {
      for (var i = 0; i < batch.length; i++) {
        if (batch[i]._reject) batch[i]._reject(e);
      }
    });
  };
  IndexedDbSink.prototype.readAll = function () {
    var self = this;
    var pending = self._pendingWrites.slice();
    return Promise.all(pending.map(function (wp) { return wp.then(function () {}, function () {}); }))
      .then(function () { return self._ensureDb(); })
      .then(function () {
        return new Promise(function (resolve, reject) {
          var store = self._tx('readonly');
          var prefix = self._transferId + ':';
          var range = (typeof IDBKeyRange !== 'undefined') ? IDBKeyRange.bound(prefix, prefix + '\uffff') : null;
          var byIndex = Object.create(null);
          var total = 0;

          function finalizeRows() {
            var rows = Object.keys(byIndex)
              .map(function (k) { return byIndex[k]; })
              .sort(function (a, b) { return a.index - b.index; });
            byIndex = null;
            var data = new Uint8Array(total);
            var off = 0;
            for (var i = 0; i < rows.length; i++) {
              data.set(rows[i].data, off);
              off += rows[i].data.byteLength;
              rows[i] = null; // serbest bırak, GC'ye izin ver
            }
            rows = null;
            resolve(data);
          }

          if (typeof store.openCursor === 'function') {
            var req = range ? store.openCursor(range) : store.openCursor();
            req.onsuccess = function () {
              var cursor = req.result;
              if (cursor) {
                var row = cursor.value;
                if (row && row.transfer_id === self._transferId && !byIndex[row.index]) {
                  byIndex[row.index] = row;
                  total += row.data.byteLength;
                }
                cursor.continue();
              } else {
                finalizeRows();
              }
            };
            req.onerror = function () { reject(req.error); };
          } else {
            var r = store.getAll();
            r.onsuccess = function () {
              var allRows = r.result || [];
              for (var i = 0; i < allRows.length; i++) {
                var row = allRows[i];
                if (row && row.transfer_id === self._transferId && !byIndex[row.index]) {
                  byIndex[row.index] = row;
                  total += row.data.byteLength;
                }
              }
              finalizeRows();
            };
            r.onerror = function () { reject(r.error); };
          }
        });
      });
  };
  IndexedDbSink.prototype.clear = function () {
    var self = this;
    var pending = self._pendingWrites.slice();
    return Promise.all(pending.map(function (wp) { return wp.then(function () {}, function () {}); }))
      .then(function () {
        if (!self._db) return;
        return new Promise(function (resolve, reject) {
          var store = self._tx('readwrite');
          var prefix = self._transferId + ':';
          var range = (typeof IDBKeyRange !== 'undefined') ? IDBKeyRange.bound(prefix, prefix + '\uffff') : null;
          if (typeof store.openCursor === 'function') {
            var req = range ? store.openCursor(range) : store.openCursor();
            req.onsuccess = function () {
              var cursor = req.result;
              if (cursor) {
                if (cursor.value && cursor.value.transfer_id === self._transferId) {
                  cursor.delete();
                }
                cursor.continue();
              } else {
                resolve();
              }
            };
            req.onerror = function () { reject(req.error); };
          } else {
            var r = store.getAll();
            r.onsuccess = function () {
              var rows = r.result || [];
              for (var i = 0; i < rows.length; i++) {
                if (rows[i].transfer_id === self._transferId) store.delete(rows[i].id);
              }
              resolve();
            };
            r.onerror = function () { reject(r.error); };
          }
        });
      });
  };
  IndexedDbSink.prototype.has = function (index) {
    var self = this;
    return self._ensureDb().then(function () {
      return new Promise(function (resolve, reject) {
        var r = self._tx('readonly').get(self._key(index));
        r.onsuccess = function () { resolve(r.result !== undefined); };
        r.onerror = function () { reject(r.error); };
      });
    });
  };
  IndexedDbSink.prototype.bitmap = function () {
    var self = this;
    var pending = self._pendingWrites.slice();
    return Promise.all(pending.map(function (wp) { return wp.then(function () {}, function () {}); }))
      .then(function () { return self._ensureDb(); })
      .then(function () {
        return new Promise(function (resolve, reject) {
          var r = self._tx('readonly').getAll();
          r.onsuccess = function () {
            var rows = (r.result || []).filter(function (row) { return row.transfer_id === self._transferId; });
            var max = -1;
            for (var i = 0; i < rows.length; i++) if (rows[i].index > max) max = rows[i].index;
            var b = [];
            for (var i = 0; i <= max; i++) b.push(false);
            for (var i = 0; i < rows.length; i++) b[rows[i].index] = true;
            resolve(b);
          };
          r.onerror = function () { reject(r.error); };
        });
      });
  };

  function PartialFileSink() {
    Sink.call(this);
    this._handle = null;
    this._writer = null;
    this._meta = null;
    this._fallback = null;
  }
  PartialFileSink.prototype = Object.create(Sink.prototype);
  PartialFileSink.prototype.open = function (meta) {
    var self = this;
    return new Promise(function (resolve, reject) {
      self._meta = meta;
      self._fallback = {};
      if (typeof window === 'undefined' || !window.showSaveFilePicker) {
        resolve(meta);
        return;
      }
      window.showSaveFilePicker({ suggestedName: meta.file_name }).then(function (handle) {
        self._handle = handle;
        return handle.createWritable();
      }).then(function (writer) {
        self._writer = writer;
        resolve(meta);
      }).catch(function () {
        resolve(meta);
      });
    });
  };
  PartialFileSink.prototype.write = function (index, bytes) {
    var self = this;
    return new Promise(function (resolve, reject) {
      if (self._fallback !== null) { self._fallback[index] = bytes; resolve(); return; }
      if (!self._writer) { reject(new Error('yazıcı yok')); return; }
      self._writer.write(bytes).then(function () { resolve(); }).catch(reject);
    });
  };
  PartialFileSink.prototype.readAll = function () {
    var self = this;
    return new Promise(function (resolve) {
      if (self._fallback !== null) {
        var chunks = [];
        for (var k in self._fallback) chunks.push(self._fallback[k]);
        var total = 0;
        for (var i = 0; i < chunks.length; i++) total += chunks[i].byteLength;
        resolve(total ? new Uint8Array(total) : null);
      } else {
        resolve(null);
      }
    });
  };
  PartialFileSink.prototype.clear = function () {
    var self = this;
    return new Promise(function (resolve) {
      if (self._writer) { try { self._writer.close(); } catch (e) {} self._writer = null; }
      self._handle = null;
      self._fallback = null;
      resolve();
    });
  };
  PartialFileSink.prototype.has = function (index) {
    return Promise.resolve(!!(this._fallback && this._fallback[index]));
  };
  PartialFileSink.prototype.bitmap = function () {
    return Promise.resolve([]);
  };

  // ---------------------------------------------------------------- Artiml SHA-256
  function IncrementalSha256() {
    this._sha = new Sha256();
  }
  IncrementalSha256.prototype.update = function (bytes) {
    this._sha.update(bytes);
    return this;
  };
  IncrementalSha256.prototype.digestHex = function () {
    return this._sha.digestHex();
  };

  // ---------------------------------------------------------------- Transfer
  /**
   * Transfer — one file transfer over the encrypted channel.
   *
   * opts:
   *   onSend   (msg)  — callback to transmit a JSON frame over the WebSocket (required)
   *   onProgress(loaded, total) — optional progress reporter
   *   onComplete(result) — optional; result = {transfer_id, file_name, file_size, data: Uint8Array}
   *   onError(err) — optional error reporter
   *   sink       (Sink) — optional receiver storage sink (default MemorySink)
   *   window     (number) — max in-flight unacked chunks (default 8)
   *   bufferedAmountThreshold (number) — stop sending when ws.bufferedAmount >= this (default 1 MB)
   *   supportsAck (boolean) — advertise/handle ack/resume frames (default true)
   *   getBufferedAmount (function) — optional fn returning current ws.bufferedAmount
   */
  function Transfer(opts) {
    opts = opts || {};
    if (!opts.onSend) throw new Error('Transfer requires opts.onSend');
    this._onSend = opts.onSend;
    this._onProgress = opts.onProgress || null;
    this._onComplete = opts.onComplete || null;
    this._onError = opts.onError || null;

    this._sink = opts.sink || new MemorySink();
    this._window = opts.window || DEFAULT_WINDOW;
    this._bufferedAmountThreshold = opts.bufferedAmountThreshold || DEFAULT_BUFFERED_AMOUNT_THRESHOLD;
    this._supportsAck = opts.supportsAck !== false;
    this._getBufferedAmount = opts.getBufferedAmount || null;

    this.state = STATE_IDLE;
    this.transfer_id = null;
    this.direction = null; // 'send' | 'recv'
    this.file_name = null;
    this.file_size = 0;
    this.chunk_count = 0;
    this.sha256 = null;
    this.mime_type = null;
    this.ts = 0;
    this._sendStart = 0; // performance.now() when sender starts streaming chunks
    this._recvStart = 0; // performance.now() when receiver gets first chunk

    // Receiver-side reassembly via sink
    this._received = 0;
    this._receivedSet = Object.create(null);
    this._sinkOpenPromise = null;
    this._pendingAccept = false;
    this._hash = null;      // incremental Sha256 (sender whole-file or receiver)
    this._invalid = false;  // hash mismatch => invalid

    // Sender-side iteration + ACK window
    this._nextIndex = 0;
    this._source = null;    // Uint8Array | File | Blob being sent
    this._streaming = false; // true when source is a File/Blob (async slice reads)
    this._sentComplete = false;
    this._inFlight = {};      // index -> frame (sent, awaiting ack)
    this._ackedUpTo = -1;     // highest contiguous acked index
  }

  /* ------------------------------------------------------------ helpers */
  Transfer.prototype._transition = function (next) {
    var prev = this.state;
    this.state = next;
    if (this._onProgress && next === STATE_TRANSFERRING) {
      // progress reported per-chunk instead; nothing here
    }
  };

  Transfer.prototype._fail = function (reason) {
    this.state = STATE_FAILED;
    if (this._onError) this._onError(new Error(reason || 'transfer failed'));
    return { ok: false, error: reason || 'transfer failed' };
  };

  Transfer.prototype._sendAbort = function (reason) {
    this._onSend({
      type: TYPE_ABORT,
      transfer_id: this.transfer_id,
      reason: reason || 'aborted',
      ts: Date.now()
    });
    if (this._onError) this._onError(new Error(reason || 'aborted'));
  };

  Transfer.prototype._isDone = function () {
    return this.state === STATE_COMPLETED || this.state === STATE_ABORTED ||
           this.state === STATE_FAILED || this.state === STATE_INVALID;
  };

  Transfer.prototype._frameData = function (index) {
    if (!this._source) return null;
    var start = index * CHUNK_SIZE;
    var end = Math.min(start + CHUNK_SIZE, this.file_size);
    if (end <= start) return null;
    if (this._source instanceof Uint8Array) {
      return this._source.subarray(start, end);
    }
    return null; // File/Blob requires async read (see _readChunkAsync)
  };

  Transfer.prototype._readChunkAsync = function (index) {
    var start = index * CHUNK_SIZE;
    var end = Math.min(start + CHUNK_SIZE, this.file_size);
    if (end <= start) return Promise.resolve(null);
    return this._readRangeAsync(start, end);
  };

  Transfer.prototype._readRangeAsync = function (start, end) {
    var blob = this._source.slice(start, end);
    return new Promise(function (resolve, reject) {
      if (blob.arrayBuffer) {
        blob.arrayBuffer().then(function (ab) {
          resolve(new Uint8Array(ab));
        }, reject);
      } else if (typeof FileReader !== 'undefined') {
        var reader = new FileReader();
        reader.onload = function () { resolve(new Uint8Array(reader.result)); };
        reader.onerror = function () { reject(reader.error || new Error('file read failed')); };
        reader.readAsArrayBuffer(blob);
      } else {
        reject(new Error('Blob array buffer reading is unavailable'));
      }
    });
  };

  Transfer.prototype._chunkFrame = function (index, chunkBytes) {
    if (this._hash) this._hash.update(chunkBytes);
    return {
      type: TYPE_CHUNK,
      transfer_id: this.transfer_id,
      index: index,
      data: base64Encode(chunkBytes),
      sha256: sha256HexOf(chunkBytes),
      ts: Date.now()
    };
  };

  /* ------------------------------------------------------------ sender */
  Transfer.prototype.createOffer = function (file) {
    if (this.state !== STATE_IDLE) {
      return this._fail('transfer busy (' + this.state + ')');
    }
    var data = file && file.data || file;
    if (!data) return this._fail('no data to send');

    this.direction = 'send';
    this.file_name = (file && file.name) || 'unknown';
    // M5: normalized receiver-side relative path (folder structure), e.g.
    // "subdir/video.mp4". Falls back to the bare file name for single files.
    this.rel_path = (file && file.rel_path) || this.file_name;
    this.mime_type = (file && (file.mimeType || file.type)) || 'application/octet-stream';
    this.ts = Date.now();
    this.transfer_id = uuid();

    // Source handling: Uint8Array => sync, File/Blob => async streaming
    if (data instanceof Uint8Array) {
      this._source = data;
      this._streaming = false;
      this.file_size = data.length || 0;
    } else if (data && typeof data.size === 'number') {
      this._source = data; // File / Blob
      this._streaming = true;
      this.file_size = data.size || 0;
    } else if (data.length !== undefined) {
      this._source = new Uint8Array(data);
      this._streaming = false;
      this.file_size = this._source.length;
    } else {
      return this._fail('unsupported data source');
    }

    this.chunk_count = Math.max(1, Math.ceil(this.file_size / CHUNK_SIZE));
    this._nextIndex = 0;
    this._sentComplete = false;
    this._inFlight = {};
    this._ackedUpTo = -1;
    this.state = STATE_OFFERING;

    var offer = {
      type: TYPE_OFFER,
      transfer_id: this.transfer_id,
      file_name: this.file_name,
      rel_path: this.rel_path,
      file_size: this.file_size,
      chunk_count: this.chunk_count,
      sha256: null, // computed for Uint8Array below; async for File/Blob
      mime_type: this.mime_type,
      ts: this.ts
    };
    if (!this._streaming) {
      this._hash = new IncrementalSha256();
      this._hash.update(this._source);
      this.sha256 = this._hash.digestHex();
      offer.sha256 = this.sha256;
    }
    return offer;
  };

  Transfer.prototype.sendOffer = function (file) {
    var self = this;
    var offer = this.createOffer(file);
    if (!offer) return this._fail('offer rejected');
    var _offerStart = (typeof performance !== 'undefined' && typeof performance.now === 'function') ? performance.now() : 0;

    if (this._streaming) {
      // Compute whole-file SHA-256 by streaming File.slice chunks (O(1) RAM).
      // Slice/read/hash errors are NOT swallowed: _fail sets state FAILED and fires
      // _onError (UI reset via pairFailBatchItem), abort sends an abort frame, and
      // the Promise rejects so the caller's catch can also run pairFailBatchItem
      // (guarded against double calls).
      return new Promise(function (resolve, reject) {
        var hash = new IncrementalSha256();
        var size = self.file_size;
        var i = 0;
        function next() {
          var start = i * HASH_READ_SIZE;
          var end = Math.min(start + HASH_READ_SIZE, size);
          if (start >= end) {
            self.sha256 = hash.digestHex();
            offer.sha256 = self.sha256;
            self._hash = hash;
            self._sendOfferFrame(offer);
            console.log("[M3] /pair sendOffer: hash-pass end, tid=", offer.transfer_id, "sha256=", self.sha256, "chunks=", self.chunk_count);
            _mark('offer_sha256', _offerStart);
            resolve(offer);
            return;
          }
          self._readRangeAsync(start, end).then(function (chunk) {
            if (!chunk) {
              var err = new Error('chunk read failed at index ' + i);
              self._fail(err.message);
              self.abort(err.message);
              reject(err);
              return;
            }
            hash.update(chunk);
            i++;
            next();
          }, function (e) {
            var err = new Error('chunk read error at index ' + i + ': ' + (e && e.message ? e.message : e));
            self._fail(err.message);
            self.abort(err.message);
            reject(err);
          });
        }
        next();
      });
    }
    this._sendOfferFrame(offer);
    console.log("[M3] /pair sendOffer: sent offer (sync), tid=", offer.transfer_id);
    _mark('offer_sync', _offerStart);
    return offer;
  };

  Transfer.prototype._sendOfferFrame = function (offer) {
    this.state = STATE_OFFERING;
    this._onSend(offer);
  };

  Transfer.prototype.sendNextChunk = function () {
    if (this.direction !== 'send') {
      return this._fail('not a sender');
    }
    if (this.state === STATE_COMPLETED || this.state === STATE_ABORTED ||
        this.state === STATE_FAILED || this.state === STATE_INVALID) {
      return null;
    }
    if (this.state === STATE_OFFERING) {
      // Wait for accept before sending chunks.
      return null;
    }
    if (this.state !== STATE_TRANSFERRING) {
      return null;
    }

    // Backpressure: in-flight <= window
    var inFlight = this._nextIndex - this._ackedUpTo - 1;
    if (inFlight >= this._window) return null;

    // Backpressure: ws.bufferedAmount threshold
    if (this._getBufferedAmount) {
      var ba = this._getBufferedAmount();
      if (ba !== null && ba !== undefined && ba >= this._bufferedAmountThreshold) return null;
    }

    // Done sending all chunks -> send complete
    if (this._nextIndex >= this.chunk_count) {
      if (!this._sentComplete) {
        this._sentComplete = true;
        var complete = {
          type: TYPE_COMPLETE,
          transfer_id: this.transfer_id,
          ts: Date.now()
        };
        if (this._supportsAck) complete.supports = ['ack', 'resume'];
        this._onSend(complete);
      }
      // No ACKs in the basic flow: once the complete frame is dispatched the
      // sender transfer is done.
      if (this._sentComplete) {
        this.state = STATE_COMPLETED;
        var _start = this._sendStart || 0;
        _mark('send_total', _start);
      }
      return null;
    }

    var index = this._nextIndex++;
    if (this._sendStart === 0) {
      this._sendStart = (typeof performance !== 'undefined' && typeof performance.now === 'function') ? performance.now() : 0;
    }

    var self = this;
    function build(chunkBytes) {
      if (!chunkBytes) return null;
      var frame = this._chunkFrame(index, chunkBytes);
      this._inFlight[index] = frame;
      var sendResult = this._onSend(frame);
      if (this._onProgress) this._onProgress(index + 1, this.chunk_count);
      // _onSend (sendTransferFrame) can now return a Promise (async, queues when
      // ws is closed). Keep synchronous return for sync _onSend callers/tests.
      if (sendResult && typeof sendResult.then === 'function') {
        return sendResult.then(function (ok) {
          if (ok === false) {
            self._nextIndex = index;
            delete self._inFlight[index];
          }
          return frame;
        }, function () {
          self._nextIndex = index;
          delete self._inFlight[index];
          return frame;
        });
      }
      if (sendResult === false) {
        self._nextIndex = index;
        delete self._inFlight[index];
      }
      return frame;
    }

    if (this._streaming) {
      // File/Blob: async slice read. Returns a promise; caller must await.
      return this._readChunkAsync(index).then(function (chunk) {
        return build.call(self, chunk);
      });
    }
    return build.call(this, this._frameData(index));
  };

  Transfer.prototype.sendAll = function () {
    var self = this;
    return new Promise(function (resolve) {
      function pump() {
        var result = self.sendNextChunk();
        var frame = (result && typeof result.then === 'function') ? undefined : result;
        var handle = (result && typeof result.then === 'function') ? result : Promise.resolve(frame);
        handle.then(function (f) {
          if (f === null) { resolve(); return; }
          pump();
        });
      }
      pump();
    });
  };

  Transfer.prototype.abort = function (reason) {
    if (this.state === STATE_COMPLETED || this.state === STATE_ABORTED) return;
    this.state = STATE_ABORTED;
    var frame = {
      type: TYPE_ABORT,
      transfer_id: this.transfer_id,
      reason: reason || 'aborted',
      ts: Date.now()
    };
    this._onSend(frame);
    if (this._onError) this._onError(new Error(reason || 'aborted'));
  };

  /* ------------------------------------------------------------ receiver */
  Transfer.prototype.onOffer = function (msg) {
    if (this.state !== STATE_IDLE) return this._fail('busy (' + this.state + ')');
    if (msg.transfer_id && this.transfer_id && msg.transfer_id !== this.transfer_id) {
      // different transfer offered while we have one; reject it
      this._onSend({ type: TYPE_REJECT, transfer_id: msg.transfer_id, reason: 'busy', ts: Date.now() });
      return null;
    }
    this.direction = 'recv';
    this.transfer_id = msg.transfer_id;
    this.file_name = msg.file_name || 'unknown';
    // M5: receiver-side relative path preserving folder structure.
    this.rel_path = msg.rel_path || this.file_name;
    this.file_size = msg.file_size || 0;
    this.chunk_count = msg.chunk_count || 0;
    this.sha256 = msg.sha256 || null;
    this.mime_type = msg.mime_type || null;
    this.ts = msg.ts || 0;
    this._received = 0;
    this._receivedSet = Object.create(null);
    this._hash = new IncrementalSha256();
    this._invalid = false;
    this._nextIndex = 0;
    this._inFlight = {};
    this._ackedUpTo = -1;

    var sinkOpen = this._sink.open({
      file_name: this.file_name,
      file_size: this.file_size,
      chunk_count: this.chunk_count,
      sha256: this.sha256,
      mime_type: this.mime_type,
      transfer_id: this.transfer_id
    });
    var self = this;
    this._sinkOpenPromise = null;
    this._pendingAccept = false;
    if (sinkOpen && typeof sinkOpen.then === 'function') {
      this._sinkOpenPromise = sinkOpen;
      sinkOpen.then(function () {
        self._sinkOpenPromise = null;
        if (self.state === STATE_ABORTED || self.state === STATE_FAILED || self.state === STATE_INVALID) {
          self._pendingAccept = false;
          return;
        }
        self.state = STATE_RECEIVING;
        if (self._pendingAccept) {
          self._pendingAccept = false;
          self.accept();
        }
      }, function (e) {
        self._sinkOpenPromise = null;
        self._pendingAccept = false;
        self._fail('sink open failed: ' + (e && e.message ? e.message : e));
      });
    } else {
      this.state = STATE_RECEIVING;
    }
    return {
      type: TYPE_ACCEPT,
      transfer_id: this.transfer_id,
      supports: this._supportsAck ? ['ack', 'resume'] : [],
      ts: Date.now()
    };
  };

  Transfer.prototype.accept = function () {
    if (this.state === STATE_IDLE && this._sinkOpenPromise) {
      this._pendingAccept = true;
      return {
        type: TYPE_ACCEPT,
        transfer_id: this.transfer_id,
        supports: this._supportsAck ? ['ack', 'resume'] : [],
        ts: Date.now(),
        pending: true
      };
    }
    if (this.state !== STATE_RECEIVING) return null;
    this.state = STATE_TRANSFERRING;
    var frame = {
      type: TYPE_ACCEPT,
      transfer_id: this.transfer_id,
      supports: this._supportsAck ? ['ack', 'resume'] : [],
      ts: Date.now()
    };
    this._onSend(frame);
    return frame;
  };

  Transfer.prototype.reject = function (reason) {
    if (this.state !== STATE_IDLE && this.state !== STATE_RECEIVING) return;
    this.state = STATE_ABORTED;
    this._onSend({
      type: TYPE_REJECT,
      transfer_id: this.transfer_id,
      reason: reason || 'rejected',
      ts: Date.now()
    });
  };

  Transfer.prototype._finalize = function () {
    if (this.state === STATE_COMPLETED || this.state === STATE_ABORTED ||
        this.state === STATE_FAILED || this.state === STATE_INVALID) {
      return;
    }
    if (this._received !== this.chunk_count) return; // not complete yet

    var readResult = this._sink.readAll();
    var self = this;
    var _finalizeStart = (typeof performance !== 'undefined' && typeof performance.now === 'function') ? performance.now() : 0;
    var done = function (data) {
      if (self.state === STATE_COMPLETED || self.state === STATE_INVALID) return;
      if (!data || data.length !== self.file_size) {
        // Size mismatch => hard failure (backward compatible with M3).
        self.state = STATE_FAILED;
        self._cleanupSink();
        if (self._onComplete) self._onComplete({
          transfer_id: self.transfer_id,
          file_name: self.file_name,
          file_size: self.file_size,
          invalid: true,
          reason: 'size mismatch'
        });
        self._sendAbort('invalid size');
        return;
      }
      var actual = sha256HexOf(data);
      _mark('finalize_sha256', _finalizeStart);
      if (self.sha256 && actual !== self.sha256) {
        // Overall hash mismatch => M4 INVALID (not delivered / not served).
        self.state = STATE_INVALID;
        self._cleanupSink();
        if (self._onComplete) self._onComplete({
          transfer_id: self.transfer_id,
          file_name: self.file_name,
          file_size: self.file_size,
          invalid: true,
          reason: 'hash mismatch'
        });
        self._sendAbort('hash mismatch: expected ' + self.sha256 + ' got ' + actual);
        return;
      }
      self.state = STATE_COMPLETED;
      var _recvStart = self._recvStart || 0;
      _mark('recv_total', _recvStart);
      if (self._onComplete) self._onComplete({
        transfer_id: self.transfer_id,
        file_name: self.file_name,
        file_size: self.file_size,
        data: data,
        invalid: false
      });
    };

    if (readResult && typeof readResult.then === 'function') {
      readResult.then(done, function (e) {
        self._fail('readAll failed: ' + (e && e.message ? e.message : e));
      });
    } else {
      done(readResult);
    }
  };

  Transfer.prototype._cleanupSink = function () {
    var r = this._sink.clear ? this._sink.clear() : undefined;
    if (r && typeof r.then === 'function') r.then(function () {}, function () {});
  };

  Transfer.prototype.onChunk = function (msg) {
    if (this.state === STATE_ABORTED || this.state === STATE_INVALID || this.state === STATE_FAILED) {
      return { ok: false, error: 'transfer closed' };
    }
    if (msg.transfer_id !== this.transfer_id) {
      return this._fail('transfer id mismatch');
    }
    if (this.state === STATE_RECEIVING || this.state === STATE_IDLE) {
      // Treat first chunk as implicit accept
      this.state = STATE_TRANSFERRING;
      this._recvStart = (typeof performance !== 'undefined' && typeof performance.now === 'function') ? performance.now() : 0;
    }
    if (this.state !== STATE_TRANSFERRING) {
      return this._fail('unexpected state ' + this.state);
    }

    var index = msg.index;
    if (index < 0 || index >= this.chunk_count) {
      return this._fail('chunk index out of range ' + index);
    }

    var bytes;
    try {
      bytes = base64Decode(msg.data);
    } catch (e) {
      return this._fail('bad chunk data');
    }

    // Per-chunk hash check
    if (msg.sha256 && sha256HexOf(bytes) !== msg.sha256) {
      return this._fail('chunk hash mismatch at index ' + index);
    }

    // Duplicate chunk => permanent failure (M3 rule preserved for sync sinks;
    // for async sinks, ignore already-received indices without corrupting hash/count).
    if (this._sink.has) {
      var hasResult = this._sink.has(index);
      if (hasResult && typeof hasResult.then === 'function') {
        if (this._receivedSet && this._receivedSet[index]) {
          return { ok: true, index: index, duplicate: true };
        }
      } else if (hasResult) {
        return this._fail('duplicate chunk at index ' + index);
      }
    }
    if (this._receivedSet && this._receivedSet[index]) {
      return { ok: true, index: index, duplicate: true };
    }

    // Incremental whole-file hash
    this._hash.update(bytes);

    // Persist via sink (sync for MemorySink; async sinks fire-and-forget for state)
    var writeResult = this._sink.write(index, bytes);

    if (!this._receivedSet) this._receivedSet = Object.create(null);
    if (!this._receivedSet[index]) {
      this._receivedSet[index] = true;
      this._received += 1;
    }
    if (this._onProgress) this._onProgress(this._received, this.chunk_count);

    var syncResult = { ok: true, index: index };

    // Auto-finalize only when ALL unique chunks (0..chunk_count-1) have been received
    if (this._received === this.chunk_count && this.state === STATE_TRANSFERRING) {
      this._finalize();
    }

    // Async sink write completion (fire-and-forget relative to state machine)
    if (writeResult && typeof writeResult.then === 'function') {
      writeResult.then(function () {}, function () {});
    }

    return syncResult;
  };

  Transfer.prototype.onComplete = function (msg) {
    if (msg.transfer_id !== this.transfer_id) return;
    if (this.state === STATE_ABORTED || this.state === STATE_INVALID) return;
    this._finalize();
  };

  Transfer.prototype.onAbort = function (msg) {
    if (msg.transfer_id !== this.transfer_id) return;
    this.state = STATE_ABORTED;
    if (this._onError) this._onError(new Error(msg.reason || 'peer aborted'));
    this._cleanupSink();
  };

  /* ------------------------------------------------------------ M4: ACK / resume */
  Transfer.prototype.onFileAck = function (msg) {
    if (msg.transfer_id !== this.transfer_id) return;
    if (this.direction !== 'send') return;
    if (msg.index == null) return;
    var index = Number(msg.index);
    if (index < this._ackedUpTo) return;
    // Ack covers all chunks <= index
    this._ackedUpTo = index;
    for (var k in this._inFlight) {
      var ki = Number(k);
      if (ki <= index) delete this._inFlight[k];
    }
  };

  Transfer.prototype.onFileResume = function (msg) {
    if (msg.transfer_id !== this.transfer_id) return;
    if (this.direction !== 'recv') return;
    // Peer wants to resume sending; reply with our missing bitmap
    this.sendFileResumeInfo();
  };

  Transfer.prototype.sendFileResumeInfo = function () {
    if (this.direction !== 'recv') return null;
    var missing = [];
    var bitmap = this._sink.bitmap ? this._sink.bitmap() : [];
    if (bitmap && typeof bitmap.then === 'function') {
      // async: cannot build synchronously; caller must use await variant
      return null;
    }
    for (var i = 0; i < bitmap.length; i++) {
      if (!bitmap[i]) missing.push(i);
    }
    return {
      type: TYPE_FILE_RESUME_INFO,
      transfer_id: this.transfer_id,
      missing: missing,
      ts: Date.now()
    };
  };

  Transfer.prototype.sendFileResume = function () {
    if (this.direction !== 'send') return null;
    // Sender asks receiver for resume info; handled by peer's onFileResume.
    return null;
  };

  Transfer.prototype.onFileResumeInfo = function (msg) {
    if (msg.transfer_id !== this.transfer_id) return;
    if (this.direction !== 'send') return;
    // Resume missing chunks from where we left off
    var missing = msg.missing || [];
    if (missing.length === 0) {
      // everything received; mark complete
      if (!this._sentComplete) {
        this._sentComplete = true;
        this._onSend({ type: TYPE_COMPLETE, transfer_id: this.transfer_id, ts: Date.now() });
      }
      return;
    }
    // Re-send missing chunks. Reset ack window to allow resend.
    missing.sort(function (a, b) { return a - b; });
    this._missingQueue = missing;
    this._missingIdx = 0;
    this.state = STATE_TRANSFERRING;
    this.sendNextMissingChunk();
  };

  Transfer.prototype.sendNextMissingChunk = function () {
    if (!this._missingQueue) return null;
    if (this._missingIdx >= this._missingQueue.length) {
      this._missingQueue = null;
      this._missingIdx = 0;
      return null;
    }
    var index = this._missingQueue[this._missingIdx++];
    var chunkBytes = this._frameData(index);
    if (!chunkBytes) return null;
    var frame = this._chunkFrame(index, chunkBytes);
    this._inFlight[index] = frame;
    this._onSend(frame);
    if (this._onProgress) this._onProgress(index + 1, this.chunk_count);
    return frame;
  };

  // Public API surface
  Transfer.CHUNK_SIZE = CHUNK_SIZE;
  Transfer.TYPE_OFFER = TYPE_OFFER;
  Transfer.TYPE_ACCEPT = TYPE_ACCEPT;
  Transfer.TYPE_REJECT = TYPE_REJECT;
  Transfer.TYPE_CHUNK = TYPE_CHUNK;
  Transfer.TYPE_COMPLETE = TYPE_COMPLETE;
  Transfer.TYPE_ABORT = TYPE_ABORT;
  Transfer.TYPE_FILE_ACK = TYPE_FILE_ACK;
  Transfer.TYPE_FILE_RESUME = TYPE_FILE_RESUME;
  Transfer.TYPE_FILE_RESUME_INFO = TYPE_FILE_RESUME_INFO;
  Transfer.STATE_IDLE = STATE_IDLE;
  Transfer.STATE_OFFERING = STATE_OFFERING;
  Transfer.STATE_RECEIVING = STATE_RECEIVING;
  Transfer.STATE_TRANSFERRING = STATE_TRANSFERRING;
  Transfer.STATE_COMPLETED = STATE_COMPLETED;
  Transfer.STATE_ABORTED = STATE_ABORTED;
  Transfer.STATE_FAILED = STATE_FAILED;
  Transfer.STATE_INVALID = STATE_INVALID;

  return {
    Transfer: Transfer,
    Sink: Sink,
    MemorySink: MemorySink,
    IndexedDbSink: IndexedDbSink,
    PartialFileSink: PartialFileSink,
    IncrementalSha256: IncrementalSha256,
    CHUNK_SIZE: CHUNK_SIZE,
    TYPE_OFFER: TYPE_OFFER,
    TYPE_ACCEPT: TYPE_ACCEPT,
    TYPE_REJECT: TYPE_REJECT,
    TYPE_CHUNK: TYPE_CHUNK,
    TYPE_COMPLETE: TYPE_COMPLETE,
    TYPE_ABORT: TYPE_ABORT,
    TYPE_FILE_ACK: TYPE_FILE_ACK,
    TYPE_FILE_RESUME: TYPE_FILE_RESUME,
    TYPE_FILE_RESUME_INFO: TYPE_FILE_RESUME_INFO,
    STATE_IDLE: STATE_IDLE,
    STATE_OFFERING: STATE_OFFERING,
    STATE_RECEIVING: STATE_RECEIVING,
    STATE_TRANSFERRING: STATE_TRANSFERRING,
    STATE_COMPLETED: STATE_COMPLETED,
    STATE_ABORTED: STATE_ABORTED,
    STATE_FAILED: STATE_FAILED,
    STATE_INVALID: STATE_INVALID
  };
});
