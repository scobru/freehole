// Test suite for Wormhole in Freenet native mode
import assert from 'node:assert/strict';
import {
  deriveChannelParams,
  getChunkWasm,
  getChannelWasm,
  deriveKeyFromCode,
  toB64,
  fromB64,
  isFreenetAvailable,
  isFreenetLocation,
  getWsUrl,
  resolveContractAssetUrl,
  isRetryablePutError,
  putChunk,
  sendViaFreenet,
  getFreenetApi,
  resetSocket,
  _setWsApiFactoryForTesting,
  encodeFEC,
  decodeFEC,
} from './web/src/shared/freenet.js';
import {
  SHELL_DOWNLOAD_MAX_BYTES,
  REVOKE_DELAY_MS,
  getShellTargetOrigin,
  sanitizeShellFilename,
  normalizeShellMimeType,
  bytesToBase64,
  canUseShellDownload,
  triggerShellDownload,
  triggerAnchorDownload,
} from './web/src/shared/browser-download.js';
import { generateCode } from './web/src/shared/wormhole-core.js';

console.log('🧪 Starting Wormhole Freenet Test Suite...\n');

try {
  // Test 1: Mnemonic code generation and key derivation
  console.log('1. Mnemonic Code & Parameter Derivation:');
  const code = generateCode();
  assert.ok(/^\d+-[a-z]+-[a-z]+$/.test(code), 'Generated mnemonic code matches format (e.g. 82-gentle-bird)');
  console.log(`   Sample code: ${code}`);

  const params = deriveChannelParams(code);
  assert.equal(params.length, 32, 'Derived channel parameter is exactly 32 bytes (BLAKE3)');
  console.log('   ✅ Parameter derivation passed.\n');

  // Test 2: WASM contract loading
  console.log('2. WASM Contract Verification:');
  const chunkWasm = await getChunkWasm();
  assert.ok(chunkWasm.code.length > 50000, 'chunk.wasm loaded successfully');
  assert.equal(chunkWasm.codeHash.length, 32, 'chunk.wasm code hash is 32 bytes');
  console.log(`   chunk.wasm size: ${chunkWasm.code.length} bytes`);

  const channelWasm = await getChannelWasm();
  assert.ok(channelWasm.code.length > 50000, 'wormhole_channel.wasm loaded successfully');
  assert.equal(channelWasm.codeHash.length, 32, 'wormhole_channel.wasm code hash is 32 bytes');
  console.log(`   wormhole_channel.wasm size: ${channelWasm.code.length} bytes`);
  console.log('   ✅ Contracts verified.\n');

  // Test 3: Base64 and Crypto Encoding
  console.log('3. Base64 & Buffer Conversion:');
  const rawBytes = new Uint8Array([0, 1, 2, 255, 128, 64, 32]);
  const b64 = toB64(rawBytes);
  const decoded = fromB64(b64);
  assert.deepEqual(rawBytes, decoded, 'Base64 encode/decode round trip');
  console.log('   ✅ Encoding verified.\n');

  // Test 4: Chunked Encryption / Decryption with IV binding
  console.log('4. End-to-End Encryption / Decryption with Chunk Binding:');
  const testSalt = crypto.getRandomValues(new Uint8Array(16));
  const testBaseIv = crypto.getRandomValues(new Uint8Array(12));
  const testKey = await deriveKeyFromCode(code, testSalt);

  const plainText = new TextEncoder().encode('Hello Freenet from Wormhole! Sovereign P2P file sharing.');
  
  // Make chunk IV bound to chunk index 0
  const chunkIv = new Uint8Array(12);
  chunkIv.set(testBaseIv.subarray(0, 8), 0);
  new DataView(chunkIv.buffer, 8, 4).setUint32(0, 0, false);

  const encryptedChunk = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv: chunkIv }, testKey, plainText)
  );
  assert.notDeepEqual(encryptedChunk, plainText);

  const decryptedChunk = new Uint8Array(
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: chunkIv }, testKey, encryptedChunk)
  );
  assert.deepEqual(decryptedChunk, plainText, 'Decrypted chunk matches original plaintext');
  console.log(`   Plaintext restored: "${new TextDecoder().decode(decryptedChunk)}"`);
  console.log('   ✅ Chunk crypto verified.\n');

  // Test 5: Freenet Node Availability Probe
  console.log('5. Freenet Node Connectivity Check:');
  const available = await isFreenetAvailable(800);
  console.log(`   Local Freenet Gateway responsiveness: ${available ? 'ACTIVE (connected)' : 'OFFLINE (probe handled cleanly)'}`);
  console.log('   ✅ Availability probe completed without crashing.\n');

  // Test 6: Reed-Solomon Erasure Coding & Loss Resilience
  console.log('6. Reed-Solomon Forward Error Correction (FEC):');
  const fecPayload = new TextEncoder().encode('Freenet Sovereign Transfer with Reed-Solomon Erasure Coding (FEC). Recoverable even with lost shards!');
  const fecResult = encodeFEC(fecPayload, { shardSize: 32, parityCount: 2 });
  assert.equal(fecResult.totalShards, fecResult.k + 2);

  // Simulate loss of shards 0 and 2 (data loss)
  const survivingShards = fecResult.shards.filter((s) => s.index !== 0 && s.index !== 2);
  const recoveredBytes = decodeFEC(survivingShards, fecResult);
  assert.deepEqual(recoveredBytes, fecPayload, 'Recovered payload matches original after losing 2 shards');
  console.log(`   Encoded into ${fecResult.k} data + ${fecResult.m} parity shards (total: ${fecResult.totalShards})`);
  console.log(`   Simulated loss of data shards #0 and #2 -> Restored payload bit-for-bit:`);
  console.log(`   "${new TextDecoder().decode(recoveredBytes)}"`);
  console.log('   ✅ Reed-Solomon FEC resilience verified.\n');

  // Test 7: Upload timeout detection, retry, verification, deferred pass & socket lifecycle
  console.log('7. Upload Timeout, Retry, Verification & Socket Lifecycle:');
  assert.equal(isRetryablePutError(new Error('Freenet request timed out (15000ms)')), true);
  assert.equal(isRetryablePutError(new Error('Request timeout')), true);
  assert.equal(isRetryablePutError(new Error('Connection closed: 1006')), true);
  assert.equal(isRetryablePutError(new Error('Freenet WebSocket closed')), true);
  assert.equal(isRetryablePutError(new Error('Invalid contract state')), false);

  try {
    // 7a. putChunk retries on timeout ("Freenet request timed out") and succeeds
    {
      const store = new Map();
      let putCalls = 0;
      let socketResets = 0;
      _setWsApiFactoryForTesting((_url, handler) => {
        socketResets++;
        const api = {
          ws: { readyState: 1, close() { this.readyState = 3; } },
          async put(req) {
            putCalls++;
            const addr = req.container.contract.key.encode();
            if (putCalls <= 2) {
              return new Promise(() => {}); // hang past timeoutMs
            }
            store.set(addr, Uint8Array.from(req.wrappedState));
            return { key: req.container.contract.key };
          },
          async get(req) {
            const addr = req.key.encode();
            if (!store.has(addr)) throw new Error('Contract not found');
            return { key: req.key, contract: null, state: Array.from(store.get(addr)) };
          },
          async update() {
            throw new Error('Contract not found');
          },
        };
        queueMicrotask(() => handler.onOpen());
        return api;
      });
      await resetSocket(0);

      const retriesSeen = [];
      const payload = new TextEncoder().encode(`retry-chunk-${Date.now()}-${Math.random()}`);
      const addr = await putChunk(payload, {
        retries: 4,
        timeoutMs: 25,
        verifyTimeoutMs: 25,
        backoffBaseMs: 5,
        socketResetDelayMs: 0,
        onRetry: (info) => retriesSeen.push(info.attempt),
      });
      assert.ok(addr.length > 20, 'putChunk returned chunk address after timeout retries');
      assert.equal(putCalls, 3, 'putChunk retried twice after timeouts and succeeded on attempt 3');
      assert.deepEqual(retriesSeen, [1, 2], 'onRetry fired for each retry attempt');
      assert.ok(socketResets >= 3, 'socket was reset across timed-out attempts');
    }

    // 7b. putChunk succeeds immediately if verification getChunk finds PUT landed despite timeout
    {
      const store = new Map();
      let putCalls = 0;
      _setWsApiFactoryForTesting((_url, handler) => {
        const api = {
          ws: { readyState: 1, close() { this.readyState = 3; } },
          async put(req) {
            putCalls++;
            const addr = req.container.contract.key.encode();
            store.set(addr, Uint8Array.from(req.wrappedState));
            return new Promise(() => {}); // simulate lost PUT ack after node stored it
          },
          async get(req) {
            const addr = req.key.encode();
            if (!store.has(addr)) throw new Error('Contract not found');
            return { key: req.key, contract: null, state: Array.from(store.get(addr)) };
          },
        };
        queueMicrotask(() => handler.onOpen());
        return api;
      });
      await resetSocket(0);

      const payload = new TextEncoder().encode(`landed-chunk-${Date.now()}-${Math.random()}`);
      const addr = await putChunk(payload, {
        retries: 3,
        timeoutMs: 25,
        verifyTimeoutMs: 25,
        backoffBaseMs: 5,
        socketResetDelayMs: 0,
      });
      assert.ok(store.has(addr), 'putChunk detected already-landed chunk via getChunk');
      assert.equal(putCalls, 1, 'putChunk did not re-upload after getChunk confirmed storage');
    }

    // 7c. putChunk does NOT retry non-retryable errors
    {
      let putCalls = 0;
      _setWsApiFactoryForTesting((_url, handler) => {
        const api = {
          ws: { readyState: 1, close() { this.readyState = 3; } },
          async put() {
            putCalls++;
            throw new Error('Invalid contract state');
          },
          async get() {
            throw new Error('Contract not found');
          },
        };
        queueMicrotask(() => handler.onOpen());
        return api;
      });
      await resetSocket(0);

      const payload = new TextEncoder().encode(`fatal-chunk-${Date.now()}-${Math.random()}`);
      await assert.rejects(
        () =>
          putChunk(payload, {
            retries: 4,
            timeoutMs: 25,
            backoffBaseMs: 5,
            socketResetDelayMs: 0,
          }),
        /Invalid contract state/
      );
      assert.equal(putCalls, 1, 'non-retryable error failed immediately without retries');
    }

    // 7d. sendViaFreenet defers a stubborn shard, uploads others, succeeds on deferred pass, and retries manifest publish
    {
      const store = new Map();
      let stubbornAddr = null;
      let stubbornAttempts = 0;
      let manifestPutAttempts = 0;
      const uploadEvents = [];

      _setWsApiFactoryForTesting((_url, handler) => {
        const api = {
          ws: { readyState: 1, close() { this.readyState = 3; } },
          async put(req) {
            const addr = req.container.contract.key.encode();
            const isSubscribe = Boolean(req.subscribe);
            if (isSubscribe) {
              manifestPutAttempts++;
              if (manifestPutAttempts === 1) {
                return new Promise(() => {}); // first manifest publish times out
              }
              store.set(addr, Uint8Array.from(req.wrappedState));
              return { key: req.container.contract.key };
            }
            if (stubbornAddr === null) {
              stubbornAddr = addr; // pin first shard as stubborn
            }
            if (addr === stubbornAddr) {
              stubbornAttempts++;
              if (stubbornAttempts <= 2) {
                return new Promise(() => {}); // exhaust pass 0 (retries=2), recover in deferred pass
              }
            }
            store.set(addr, Uint8Array.from(req.wrappedState));
            return { key: req.container.contract.key };
          },
          async get(req) {
            const addr = req.key.encode();
            if (!store.has(addr)) throw new Error('Contract not found');
            return { key: req.key, contract: null, state: Array.from(store.get(addr)) };
          },
          async update() {
            throw new Error('Contract not found');
          },
        };
        queueMicrotask(() => handler.onOpen());
        return api;
      });
      await resetSocket(0);

      // 600 KB -> 3 data shards + 1 parity shard (4 shards total at CHUNK_SIZE=256KB)
      const fileBytes = new Uint8Array(600 * 1024);
      for (let i = 0; i < fileBytes.length; i += 257) {
        fileBytes[i] = (i * 31) & 0xff;
      }

      const sendRes = await sendViaFreenet({
        file: fileBytes,
        filename: 'deferred-test.bin',
        size: fileBytes.byteLength,
        type: 'application/octet-stream',
        code: '99-test-shard',
        putTimeoutMs: 25,
        passPutRetries: 2,
        finalPassPutRetries: 3,
        deferredPasses: 2,
        deferredPassDelayMs: 5,
        backoffBaseMs: 5,
        verifyTimeoutMs: 20,
        socketResetDelayMs: 0,
        onStatusChange: (evt) => uploadEvents.push(evt),
      });

      assert.equal(sendRes.manifest.chunks.length, sendRes.manifest.totalChunks);
      assert.equal(sendRes.manifest.chunks[0], stubbornAddr, 'deferred shard kept exact position 0 in manifest.chunks');
      assert.ok(new Set(sendRes.manifest.chunks).size === sendRes.manifest.totalChunks, 'all shard addresses stored');
      assert.equal(stubbornAttempts, 3, 'stubborn shard failed 2 attempts in pass 0 and succeeded on deferred pass');
      assert.equal(manifestPutAttempts, 2, 'manifest publish retried after timeout and succeeded');
      assert.ok(
        uploadEvents.some((e) => e.warning === true && /deferring/i.test(e.message)),
        'emitted warning status when deferring timed-out shard'
      );
    }

    // 7e. Stale onClose from an earlier reset socket does not clear a newer apiPromise
    {
      const handlers = [];
      let connCount = 0;
      _setWsApiFactoryForTesting((_url, handler) => {
        connCount++;
        handlers.push(handler);
        const api = {
          id: connCount,
          ws: { readyState: 1, close() { this.readyState = 3; } },
        };
        queueMicrotask(() => handler.onOpen());
        return api;
      });
      await resetSocket(0);

      const first = await getFreenetApi();
      await resetSocket(0);
      const second = await getFreenetApi();
      assert.notEqual(first.id, second.id, 'resetSocket opens a fresh connection');

      // Simulate late close from first socket
      handlers[0].onClose();
      const afterStaleClose = await getFreenetApi();
      assert.equal(afterStaleClose.id, second.id, 'stale onClose did not clobber active connection');
    }
  } finally {
    _setWsApiFactoryForTesting(null);
    await resetSocket(0);
  }
  console.log('   ✅ Upload timeout, retry, verification & socket lifecycle verified.\n');

  // Test 8: Freenet URL detection, WS/asset resolution & Firefox-safe downloads
  console.log('8. Freenet URL Detection, Asset Resolution & Firefox-Safe Downloads:');

  // 8a. isFreenetLocation
  assert.equal(isFreenetLocation({ port: '7509', pathname: '/', search: '', hostname: '127.0.0.1', protocol: 'http:' }), true);
  assert.equal(isFreenetLocation({ port: '', pathname: '/v1/contract/web/abc/', search: '', hostname: 'gw.example', protocol: 'https:' }), true);
  assert.equal(isFreenetLocation({ port: '', pathname: '/v2/contract/web/abc/', search: '', hostname: 'gw.example', protocol: 'https:' }), true);
  assert.equal(isFreenetLocation({ port: '', pathname: '/app/', search: '?__sandbox=1', hostname: 'gw.example', protocol: 'https:' }), true);
  assert.equal(isFreenetLocation({ port: '', pathname: '/', search: '', hostname: 'portal.freenet', protocol: 'http:' }), true);
  assert.equal(isFreenetLocation({ port: '', pathname: '/', search: '', hostname: 'example', protocol: 'freenet:' }), true);
  assert.equal(isFreenetLocation({ port: '', pathname: '/', search: '', hostname: 'freehole.vercel.app', protocol: 'https:' }), false);

  // 8b. getWsUrl
  assert.equal(
    getWsUrl({ port: '7509', host: '127.0.0.1:7509', pathname: '/v1/contract/web/abc/', search: '?__sandbox=1', hostname: '127.0.0.1', protocol: 'http:' }).toString(),
    'ws://127.0.0.1:7509/v1/contract/command'
  );
  assert.equal(
    getWsUrl({ port: '7509', host: 'localhost:7509', pathname: '/v1/contract/web/abc/', search: '', hostname: 'localhost', protocol: 'http:' }).toString(),
    'ws://localhost:7509/v1/contract/command'
  );
  assert.equal(
    getWsUrl({ port: '', host: 'gateway.example', pathname: '/v2/contract/web/abc/', search: '?__sandbox=1', hostname: 'gateway.example', protocol: 'https:' }).toString(),
    'wss://gateway.example/v1/contract/command'
  );
  assert.equal(
    getWsUrl({ port: '', host: 'freehole.vercel.app', pathname: '/', search: '', hostname: 'freehole.vercel.app', protocol: 'https:' }).toString(),
    'ws://127.0.0.1:7509/v1/contract/command'
  );

  // 8c. resolveContractAssetUrl
  assert.equal(
    resolveContractAssetUrl('chunk.wasm', { href: 'http://127.0.0.1:7509/v1/contract/web/6d7GS576/?__sandbox=1' }),
    'http://127.0.0.1:7509/v1/contract/web/6d7GS576/chunk.wasm'
  );
  assert.equal(
    resolveContractAssetUrl('wormhole_channel.wasm', { href: 'https://gw.example/v2/contract/web/6d7GS576?__sandbox=1' }),
    'https://gw.example/v2/contract/web/6d7GS576/wormhole_channel.wasm'
  );
  assert.equal(resolveContractAssetUrl('chunk.wasm', null), './chunk.wasm');

  // 8d. Shell download helpers
  assert.equal(getShellTargetOrigin({ href: 'http://127.0.0.1:7509/v1/contract/web/abc/?__sandbox=1' }), 'http://127.0.0.1:7509');
  assert.equal(getShellTargetOrigin({ href: 'about:blank' }), '*');

  assert.equal(sanitizeShellFilename('../../.secret\0/path\\file.bin'), 'file.bin');
  assert.equal(sanitizeShellFilename('...'), 'download');
  assert.equal(sanitizeShellFilename('a'.repeat(150)).length, 128);

  assert.equal(normalizeShellMimeType('text/plain'), 'text/plain');
  assert.equal(normalizeShellMimeType('application/pdf'), 'application/octet-stream');

  const samplePayload = new Uint8Array(70 * 1024);
  for (let i = 0; i < samplePayload.length; i++) samplePayload[i] = i & 0xff;
  assert.equal(bytesToBase64(samplePayload), Buffer.from(samplePayload).toString('base64'));

  assert.equal(canUseShellDownload(1024, { isFreenet: true, hasParent: true }), true);
  assert.equal(canUseShellDownload(SHELL_DOWNLOAD_MAX_BYTES, { isFreenet: true, hasParent: true }), true);
  assert.equal(canUseShellDownload(SHELL_DOWNLOAD_MAX_BYTES + 1, { isFreenet: true, hasParent: true }), false);
  assert.equal(canUseShellDownload(1024, { isFreenet: false, hasParent: true }), false);
  assert.equal(canUseShellDownload(1024, { isFreenet: true, hasParent: false }), false);

  const postedMessages = [];
  const sent = triggerShellDownload({
    bytes: new Uint8Array([1, 2, 3, 4]),
    filename: '../dir/..hello.txt',
    mimeType: 'image/png',
    parentWindow: {
      postMessage(msg, targetOrigin) {
        postedMessages.push({ msg, targetOrigin });
      },
    },
    targetOrigin: 'http://127.0.0.1:7509',
  });
  assert.equal(sent, true);
  assert.equal(postedMessages.length, 1);
  assert.deepEqual(postedMessages[0], {
    msg: {
      __freenet_shell__: true,
      type: 'download',
      filename: 'hello.txt',
      base64: Buffer.from([1, 2, 3, 4]).toString('base64'),
      mimeType: 'application/octet-stream',
    },
    targetOrigin: 'http://127.0.0.1:7509',
  });

  // 8e. triggerAnchorDownload defers URL.revokeObjectURL
  let clicked = false;
  let appended = false;
  let removed = false;
  const revokedUrls = [];
  const scheduledTimers = [];
  const fakeLink = {
    href: '',
    download: '',
    style: {},
    parentNode: null,
    click() {
      clicked = true;
    },
  };
  const fakeDoc = {
    createElement(tag) {
      assert.equal(tag, 'a');
      return fakeLink;
    },
    body: {
      appendChild(el) {
        appended = true;
        el.parentNode = this;
      },
      removeChild(el) {
        removed = true;
        el.parentNode = null;
      },
    },
  };
  const fakeUrlApi = {
    createObjectURL() {
      return 'blob:fake-url-1';
    },
    revokeObjectURL(u) {
      revokedUrls.push(u);
    },
  };
  const fakeSetTimeout = (fn, delay) => {
    scheduledTimers.push({ fn, delay });
    return 1;
  };
  const anchorUrl = triggerAnchorDownload(new Blob(['hi']), 'report.txt', {
    doc: fakeDoc,
    urlApi: fakeUrlApi,
    setTimeoutFn: fakeSetTimeout,
  });
  assert.equal(anchorUrl, 'blob:fake-url-1');
  assert.equal(clicked, true);
  assert.equal(appended, true);
  assert.equal(removed, true);
  assert.equal(revokedUrls.length, 0, 'revokeObjectURL must NOT run synchronously');
  assert.equal(scheduledTimers.length, 1);
  assert.equal(scheduledTimers[0].delay, REVOKE_DELAY_MS);
  scheduledTimers[0].fn();
  assert.deepEqual(revokedUrls, ['blob:fake-url-1'], 'revokeObjectURL runs after deferred timer');

  console.log('   ✅ Freenet URL detection, asset resolution & Firefox-safe downloads verified.\n');

  console.log('🎉 All Wormhole Freenet tests passed successfully!\n');
} catch (err) {
  console.error('❌ Test failed:', err);
  process.exit(1);
}
