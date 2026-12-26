/**
 * Wormhole Freenet Adapter
 * Provides chunk-based decentralized file storage and rendezvous signaling on Freenet.
 */

import {
  ContractContainer,
  ContractKey,
  ContractType,
  DeltaUpdate,
  FreenetWsApi,
  GetRequest,
  PutRequest,
  UpdateData,
  UpdateDataType,
  UpdateRequest,
  WasmContractV1,
} from '@freenetorg/freenet-stdlib';
import { ContractCodeT } from '@freenetorg/freenet-stdlib/common';
import { RelatedContractsT } from '@freenetorg/freenet-stdlib/client-request';
import { blake3 } from '@noble/hashes/blake3.js';
import { sha512 } from '@noble/hashes/sha2.js';
import * as ed25519 from '@noble/ed25519';
import { encodeFEC, decodeFEC, regenerateShard } from 'freenet-blob';

ed25519.hashes.sha512 = sha512;

export { encodeFEC, decodeFEC, regenerateShard };

const isNode =
  typeof process !== 'undefined' &&
  Boolean(process.versions?.node) &&
  typeof window === 'undefined';

export const CHUNK_SIZE = 256 * 1024; // 256 KB per chunk
const PUT_TIMEOUT_MS = 30000;
const GET_TIMEOUT_MS = 20000;
const CONNECT_TIMEOUT_MS = 10000;
const VERIFY_TIMEOUT_MS = 5000;
const PUT_RETRIES = 5;
const PASS_PUT_RETRIES = 3;
const DEFERRED_PASSES = 2;
const DEFERRED_PASS_DELAY_MS = 3000;
const MAX_BACKOFF_MS = 16000;
const GET_CONCURRENCY = 6;

const RETRYABLE_PUT_ERROR_RE =
  /timed?\s*out|connection closed|websocket closed|websocket|not open|closing or closed|invalidstateerror|socket|disconnected|broken pipe|econnreset|econnrefused|etimedout|channel closed/i;

export function isRetryablePutError(err) {
  return RETRYABLE_PUT_ERROR_RE.test(String(err?.message || err));
}

let wsApiFactory = (url, handler, authToken) => new FreenetWsApi(url, handler, authToken);

export function _setWsApiFactoryForTesting(factory) {
  wsApiFactory =
    typeof factory === 'function'
      ? factory
      : (url, handler, authToken) => new FreenetWsApi(url, handler, authToken);
}

export function isFreenetLocation(loc = globalThis.location) {
  if (!loc) return false;
  const pathname = typeof loc.pathname === 'string' ? loc.pathname : '';
  const search = typeof loc.search === 'string' ? loc.search : '';
  const hostname = typeof loc.hostname === 'string' ? loc.hostname : '';
  return (
    loc.port === '7509' ||
    /\/v\d+\/contract\//.test(pathname) ||
    search.includes('__sandbox=1') ||
    hostname.endsWith('freenet') ||
    loc.protocol === 'freenet:'
  );
}

export function getWsUrl(loc = globalThis.location) {
  if (!loc) return new URL('ws://127.0.0.1:7509/v1/contract/command');
  const isFreenet = isFreenetLocation(loc);
  if (isFreenet && loc.host) {
    const proto = loc.protocol === 'https:' ? 'wss' : 'ws';
    return new URL(`${proto}://${loc.host}/v1/contract/command`);
  }
  return new URL('ws://127.0.0.1:7509/v1/contract/command');
}

export function resolveContractAssetUrl(assetFilename, loc = globalThis.location) {
  const href = typeof loc?.href === 'string' ? loc.href : '';
  if (href.startsWith('http://') || href.startsWith('https://')) {
    try {
      const parsed = new URL(href);
      let pathname = parsed.pathname || '/';
      if (/\/v\d+\/contract\/web\/[^/]+$/.test(pathname)) {
        pathname += '/';
      }
      const base = pathname.replace(/[^/]*$/, '');
      return `${parsed.origin}${base}${assetFilename}`;
    } catch {
      // fall through to relative path
    }
  }
  return `./${assetFilename}`;
}

let apiPromise = null;
let activeApi = null;
export const updateListeners = new Set();

export function getFreenetApi() {
  if (apiPromise) {
    if (activeApi?.ws && activeApi.ws.readyState >= 2) {
      apiPromise = null;
      activeApi = null;
    } else {
      return apiPromise;
    }
  }

  let currentPromise;
  currentPromise = new Promise((resolve, reject) => {
    const url = getWsUrl();
    let api = null;
    let settled = false;
    const connectTimer = setTimeout(() => {
      if (settled) return;
      settled = true;
      if (apiPromise === currentPromise) {
        apiPromise = null;
        activeApi = null;
      }
      try {
        api?.ws?.close?.();
      } catch {
        // ignore close error on connect timeout
      }
      reject(new Error(`Freenet WebSocket connect timed out (${CONNECT_TIMEOUT_MS}ms)`));
    }, CONNECT_TIMEOUT_MS);

    const handler = {
      onContractPut() {},
      onContractGet() {},
      onContractUpdate() {},
      onContractUpdateNotification(n) {
        const keyEnc = n.key?.encode ? n.key.encode() : String(n.key);
        for (const fn of updateListeners) {
          try {
            fn(keyEnc);
          } catch (e) {
            console.warn('[Freenet] update listener error:', e);
          }
        }
      },
      onContractNotFound() {},
      onDelegateResponse() {},
      onErr(e) {
        console.error('[Freenet] WS Error:', e?.cause || e);
      },
      onOpen() {
        clearTimeout(connectTimer);
        if (settled) return;
        settled = true;
        resolve(api);
      },
      onClose() {
        clearTimeout(connectTimer);
        if (apiPromise === currentPromise) {
          apiPromise = null;
          activeApi = null;
        }
        if (settled) return;
        settled = true;
        reject(new Error('Freenet WebSocket closed'));
      },
    };

    try {
      api = wsApiFactory(url, handler, '');
      if (apiPromise === currentPromise) {
        activeApi = api;
      }
    } catch (err) {
      clearTimeout(connectTimer);
      if (apiPromise === currentPromise) {
        apiPromise = null;
        activeApi = null;
      }
      if (!settled) {
        settled = true;
        reject(err);
      }
    }
  });

  apiPromise = currentPromise;
  return apiPromise;
}

export async function resetSocket(settleMs = 200) {
  const prevApi = activeApi;
  apiPromise = null;
  activeApi = null;
  try {
    if (prevApi?.ws && typeof prevApi.ws.close === 'function') {
      prevApi.ws.close();
    }
  } catch {
    // ignore close error
  }
  if (settleMs > 0) {
    await new Promise((r) => setTimeout(r, settleMs));
  }
}

const withTimeout = (p, ms) => {
  let timer;
  return Promise.race([
    p,
    new Promise((_, rej) => {
      timer = setTimeout(() => rej(new Error(`Freenet request timed out (${ms}ms)`)), ms);
    }),
  ]).finally(() => clearTimeout(timer));
};

export async function isFreenetAvailable(timeoutMs = 1500) {
  return new Promise((resolve) => {
    try {
      const url = getWsUrl();
      const ws = new WebSocket(url.toString());
      const timer = setTimeout(() => {
        try {
          ws.close();
        } catch (_) {}
        resolve(false);
      }, timeoutMs);
      ws.onopen = () => {
        clearTimeout(timer);
        try {
          ws.close();
        } catch (_) {}
        resolve(true);
      };
      ws.onerror = () => {
        clearTimeout(timer);
        try {
          ws.close();
        } catch (_) {}
        resolve(false);
      };
    } catch (_) {
      resolve(false);
    }
  });
}

// ---------------------------------------------------------------- WASM Code Loaders
let chunkWasmCache = null;
export async function getChunkWasm() {
  if (chunkWasmCache) return chunkWasmCache;
  let code;
  if (isNode) {
    const fs = await import('node:fs');
    const path = await import('node:path');
    const { fileURLToPath } = await import('node:url');
    const currentDir = path.dirname(fileURLToPath(import.meta.url));
    const candidates = [
      path.resolve(currentDir, '../../../contracts/chunk.wasm'),
      path.resolve(currentDir, '../../contracts/chunk.wasm'),
      path.resolve(currentDir, '../contracts/chunk.wasm'),
      path.resolve(process.cwd(), 'contracts/chunk.wasm'),
      path.resolve(process.cwd(), 'web/public/chunk.wasm'),
    ];
    let found = null;
    for (const c of candidates) {
      if (fs.existsSync(c)) {
        found = c;
        break;
      }
    }
    if (!found) throw new Error('chunk.wasm not found in contracts directory');
    code = new Uint8Array(fs.readFileSync(found));
  } else {
    const u = resolveContractAssetUrl('chunk.wasm');
    const r = await fetch(u);
    if (!r.ok) throw new Error(`Cannot fetch chunk.wasm from ${u}: HTTP ${r.status}`);
    code = new Uint8Array(await r.arrayBuffer());
  }
  const codeHash = blake3(code);
  chunkWasmCache = { code, codeHash };
  return chunkWasmCache;
}

let channelWasmCache = null;
export async function getChannelWasm() {
  if (channelWasmCache) return channelWasmCache;
  let code;
  if (isNode) {
    const fs = await import('node:fs');
    const path = await import('node:path');
    const { fileURLToPath } = await import('node:url');
    const currentDir = path.dirname(fileURLToPath(import.meta.url));
    const candidates = [
      path.resolve(currentDir, '../../../contracts/wormhole_channel.wasm'),
      path.resolve(currentDir, '../../contracts/wormhole_channel.wasm'),
      path.resolve(currentDir, '../contracts/wormhole_channel.wasm'),
      path.resolve(process.cwd(), 'contracts/wormhole_channel.wasm'),
      path.resolve(process.cwd(), 'web/public/wormhole_channel.wasm'),
    ];
    let found = null;
    for (const c of candidates) {
      if (fs.existsSync(c)) {
        found = c;
        break;
      }
    }
    if (!found) throw new Error('wormhole_channel.wasm not found in contracts directory');
    code = new Uint8Array(fs.readFileSync(found));
  } else {
    const u = resolveContractAssetUrl('wormhole_channel.wasm');
    const r = await fetch(u);
    if (!r.ok) throw new Error(`Cannot fetch wormhole_channel.wasm from ${u}: HTTP ${r.status}`);
    code = new Uint8Array(await r.arrayBuffer());
  }
  const codeHash = blake3(code);
  channelWasmCache = { code, codeHash };
  return channelWasmCache;
}

// ---------------------------------------------------------------- Chunk Storage
const chunkKeys = new Map();
const knownChunks = new Set();

export async function putChunk(content, options = {}) {
  const {
    retries = PUT_RETRIES,
    timeoutMs = PUT_TIMEOUT_MS,
    verifyTimeoutMs = VERIFY_TIMEOUT_MS,
    backoffBaseMs = 1000,
    maxBackoffMs = MAX_BACKOFF_MS,
    socketResetDelayMs = 200,
    onRetry = null,
  } = options;

  const bytes = content instanceof Uint8Array ? content : new Uint8Array(content);
  const { code, codeHash } = await getChunkWasm();
  const params = blake3(bytes);
  const instanceId = blake3(new Uint8Array([...codeHash, ...params]));
  const key = new ContractKey(instanceId, codeHash);
  const addr = key.encode();
  chunkKeys.set(addr, key);

  if (knownChunks.has(addr)) {
    return addr;
  }

  const contract = new WasmContractV1(
    new ContractCodeT(Array.from(code), Array.from(codeHash)),
    Array.from(params),
    key
  );

  // A slow node must not kill a many-chunk upload: retry a timed-out chunk with backoff before giving up.
  for (let attempt = 1; ; attempt++) {
    try {
      const client = await getFreenetApi();
      await withTimeout(
        client.put(
          new PutRequest(
            new ContractContainer(ContractType.WasmContractV1, contract),
            Array.from(bytes),
            new RelatedContractsT()
          )
        ),
        timeoutMs
      );
      break;
    } catch (err) {
      if (/already stored|duplicate/i.test(String(err))) break;
      if (!isRetryablePutError(err)) throw err;
      await resetSocket(socketResetDelayMs);
      try {
        await getChunk(addr, verifyTimeoutMs); // the put may have landed despite the timeout
        break;
      } catch (probeErr) {
        if (isRetryablePutError(probeErr)) {
          await resetSocket(socketResetDelayMs);
        }
        if (attempt >= retries) {
          const finalErr = new Error(
            `Freenet chunk ${addr} timed out after ${attempt} attempts (${err.message || err})`
          );
          finalErr.retryable = true;
          finalErr.cause = err;
          throw finalErr;
        }
        const delayMs = Math.min(backoffBaseMs * 2 ** (attempt - 1), maxBackoffMs);
        onRetry?.({ attempt, maxRetries: retries, delayMs, addr, error: err });
        if (delayMs > 0) {
          await new Promise((r) => setTimeout(r, delayMs));
        }
      }
    }
  }

  knownChunks.add(addr);
  return addr;
}

export async function getChunk(addr, timeoutMs = GET_TIMEOUT_MS) {
  const client = await getFreenetApi();
  let key = chunkKeys.get(addr);
  if (!key) {
    key = ContractKey.fromInstanceId(addr);
  }

  const res = await withTimeout(
    client.get(new GetRequest(key, false)),
    timeoutMs
  );

  if (res.key?.codePart && res.key.codePart()?.length === 32) {
    chunkKeys.set(addr, res.key);
  }
  return new Uint8Array(res.state);
}

// ---------------------------------------------------------------- Channel & Manifest
function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function deriveChannelSigningKey(code) {
  const text = new TextEncoder().encode(`wormhole-channel-v1:${code.trim().toLowerCase()}`);
  return blake3(text);
}

export function deriveChannelParams(code) {
  const sk = deriveChannelSigningKey(code);
  return ed25519.getPublicKey(sk);
}

export function signChannelState(code, stateData) {
  const sk = deriveChannelSigningKey(code);
  const enc = new TextEncoder();
  const signed = { ...stateData };

  if (signed.manifest !== undefined && signed.manifest !== null) {
    const updatedAt = signed.updated_at ?? Date.now();
    signed.updated_at = updatedAt;
    const msg = enc.encode(`wormhole-channel-v1:manifest:${updatedAt}:${signed.manifest}`);
    signed.manifest_sig = bytesToHex(ed25519.sign(msg, sk));
  }

  if (signed.offer !== undefined && signed.offer !== null) {
    const offerUpdatedAt = signed.offer_updated_at ?? signed.updated_at ?? Date.now();
    signed.offer_updated_at = offerUpdatedAt;
    const msg = enc.encode(`wormhole-channel-v1:offer:${offerUpdatedAt}:${signed.offer}`);
    signed.offer_sig = bytesToHex(ed25519.sign(msg, sk));
  }

  if (signed.answer !== undefined && signed.answer !== null) {
    const answerUpdatedAt = signed.answer_updated_at ?? signed.updated_at ?? Date.now();
    signed.answer_updated_at = answerUpdatedAt;
    const msg = enc.encode(`wormhole-channel-v1:answer:${answerUpdatedAt}:${signed.answer}`);
    signed.answer_sig = bytesToHex(ed25519.sign(msg, sk));
  }

  if (Array.isArray(signed.candidates) && signed.candidates.length > 0) {
    const candidateSigs = { ...(signed.candidate_sigs || {}) };
    for (const c of signed.candidates) {
      const msg = enc.encode(`wormhole-channel-v1:candidate:${c}`);
      candidateSigs[c] = bytesToHex(ed25519.sign(msg, sk));
    }
    signed.candidate_sigs = candidateSigs;
  }

  return signed;
}

export async function getChannelKey(code) {
  const { codeHash } = await getChannelWasm();
  const params = deriveChannelParams(code);
  const instanceId = blake3(new Uint8Array([...codeHash, ...params]));
  return new ContractKey(instanceId, codeHash);
}

export async function publishChannel(code, stateData, options = {}) {
  const {
    retries = PUT_RETRIES,
    timeoutMs = PUT_TIMEOUT_MS,
    verifyTimeoutMs = VERIFY_TIMEOUT_MS,
    backoffBaseMs = 1000,
    maxBackoffMs = MAX_BACKOFF_MS,
    socketResetDelayMs = 200,
    onRetry = null,
  } = options;

  const { code: wasmCode, codeHash } = await getChannelWasm();
  const params = deriveChannelParams(code);
  const key = await getChannelKey(code);
  const signedState = signChannelState(code, stateData);
  const jsonBytes = Array.from(new TextEncoder().encode(JSON.stringify(signedState)));

  for (let attempt = 1; ; attempt++) {
    try {
      const client = await getFreenetApi();
      // Try updating first; if not found, put it
      try {
        await withTimeout(
          client.update(
            new UpdateRequest(
              key,
              new UpdateData(UpdateDataType.DeltaUpdate, new DeltaUpdate(jsonBytes))
            )
          ),
          timeoutMs
        );
      } catch (updateErr) {
        if (isRetryablePutError(updateErr)) {
          await resetSocket(socketResetDelayMs);
        }
        const putClient = await getFreenetApi();
        const contract = new WasmContractV1(
          new ContractCodeT(Array.from(wasmCode), Array.from(codeHash)),
          Array.from(params),
          key
        );
        await withTimeout(
          putClient.put(
            new PutRequest(
              new ContractContainer(ContractType.WasmContractV1, contract),
              jsonBytes,
              new RelatedContractsT(),
              true
            )
          ),
          timeoutMs
        );
      }
      break;
    } catch (err) {
      if (/already stored|duplicate/i.test(String(err))) break;
      if (!isRetryablePutError(err)) throw err;
      await resetSocket(socketResetDelayMs);
      try {
        const existing = await getChannel(code, false, verifyTimeoutMs);
        if (existing?.manifest && existing.manifest === stateData?.manifest) {
          break;
        }
      } catch (probeErr) {
        if (isRetryablePutError(probeErr)) {
          await resetSocket(socketResetDelayMs);
        }
      }
      if (attempt >= retries) {
        const finalErr = new Error(
          `Freenet channel publish timed out after ${attempt} attempts (${err.message || err})`
        );
        finalErr.retryable = true;
        finalErr.cause = err;
        throw finalErr;
      }
      const delayMs = Math.min(backoffBaseMs * 2 ** (attempt - 1), maxBackoffMs);
      onRetry?.({ attempt, maxRetries: retries, delayMs, error: err });
      if (delayMs > 0) {
        await new Promise((r) => setTimeout(r, delayMs));
      }
    }
  }
}

export async function getChannel(code, subscribe = true, timeoutMs = GET_TIMEOUT_MS) {
  const client = await getFreenetApi();
  const key = await getChannelKey(code);
  try {
    const res = await withTimeout(
      client.get(new GetRequest(key, false, subscribe)),
      timeoutMs
    );
    if (!res.state || res.state.length === 0) return null;
    const str = new TextDecoder().decode(Uint8Array.from(res.state));
    return JSON.parse(str);
  } catch (e) {
    if (/not found/i.test(String(e))) {
      return null;
    }
    throw e;
  }
}

export async function onChannelUpdate(code, callback) {
  const key = await getChannelKey(code);
  const targetEncoded = key.encode();
  const listener = (keyStr) => {
    if (keyStr === targetEncoded) {
      getChannel(code, false)
        .then((state) => {
          if (state) callback(state);
        })
        .catch(() => {});
    }
  };
  updateListeners.add(listener);
  return () => updateListeners.delete(listener);
}

// ---------------------------------------------------------------- Crypto & High-Level Transfer
const cryptoSubtle = globalThis.crypto?.subtle || globalThis.window?.crypto?.subtle;

function getSubtleCrypto() {
  if (cryptoSubtle) return cryptoSubtle;
  throw new Error('WebCrypto subtle is not available in this environment');
}

export async function deriveKeyFromCode(code, salt) {
  const subtle = getSubtleCrypto();
  const enc = new TextEncoder();
  const baseKey = await subtle.importKey('raw', enc.encode(code), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations: 100000,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

function makeChunkIv(baseIv, chunkIndex) {
  const iv = new Uint8Array(12);
  iv.set(baseIv.subarray(0, 8), 0);
  const view = new DataView(iv.buffer, 8, 4);
  view.setUint32(0, chunkIndex, false);
  return iv;
}

export function normalizeBase64(str) {
  if (typeof str !== 'string') {
    throw new Error('Invalid base64 input');
  }
  let normalized = str.replace(/[\r\n\s]/g, '').replace(/-/g, '+').replace(/_/g, '/');
  const remainder = normalized.length % 4;
  if (remainder === 1) {
    throw new Error('Invalid base64 string length');
  }
  if (remainder > 0) {
    normalized += '='.repeat(4 - remainder);
  }
  return normalized;
}

export function toB64(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  const CHUNK = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i += CHUNK) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return normalizeBase64(btoa(binary));
}

export function fromB64(str) {
  const normalized = normalizeBase64(str);
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(normalized, 'base64'));
  }
  const binary = atob(normalized);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Upload and encrypt a file to Freenet via chunk contracts and a channel manifest.
 */
export async function sendViaFreenet({
  file,
  filename,
  size,
  type,
  lastModified,
  code,
  onProgress = () => {},
  onStatusChange = () => {},
  putTimeoutMs = PUT_TIMEOUT_MS,
  passPutRetries = PASS_PUT_RETRIES,
  finalPassPutRetries = PUT_RETRIES,
  deferredPasses = DEFERRED_PASSES,
  deferredPassDelayMs = DEFERRED_PASS_DELAY_MS,
  backoffBaseMs = 1000,
  verifyTimeoutMs = VERIFY_TIMEOUT_MS,
  socketResetDelayMs = 200,
}) {
  const subtle = getSubtleCrypto();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const baseIv = crypto.getRandomValues(new Uint8Array(12));
  const aesKey = await deriveKeyFromCode(code, salt);

  const fileBytes = file instanceof Uint8Array ? file : new Uint8Array(await file.arrayBuffer());
  const fileSize = size ?? fileBytes.byteLength;

  // Apply Forward Error Correction (Reed-Solomon Erasure Coding)
  const fecResult = encodeFEC(fileBytes, { shardSize: CHUNK_SIZE });
  const totalShards = fecResult.totalShards;
  const numDataShards = fecResult.k;
  const numParityShards = fecResult.m;

  onStatusChange({
    code,
    status: 'freenet-uploading-chunks',
    message: `Encrypting & uploading to Freenet (${totalShards} shards: ${numDataShards} data + ${numParityShards} parity)...`,
  });

  const encryptShard = async (i) => {
    const shard = fecResult.shards[i];
    const chunkIv = makeChunkIv(baseIv, i);
    return new Uint8Array(
      await subtle.encrypt({ name: 'AES-GCM', iv: chunkIv }, aesKey, shard.data)
    );
  };

  const shardLabel = (i) =>
    fecResult.shards[i].isParity
      ? `Parity ${i - numDataShards + 1}/${numParityShards}`
      : `Data ${i + 1}/${numDataShards}`;

  const chunkAddrs = new Array(totalShards);
  let uploadedCount = 0;
  let pending = Array.from({ length: totalShards }, (_, i) => i);

  for (let pass = 0; pass <= deferredPasses && pending.length > 0; pass++) {
    if (pass > 0) {
      onStatusChange({
        code,
        status: 'freenet-uploading-chunks',
        message: `Retrying ${pending.length} timed-out shard(s) (pass ${pass}/${deferredPasses})...`,
      });
      await resetSocket(socketResetDelayMs);
      if (deferredPassDelayMs > 0) {
        await new Promise((r) => setTimeout(r, deferredPassDelayMs));
      }
    }

    const deferred = [];
    const failedFinal = [];
    const retries = pass === deferredPasses ? finalPassPutRetries : passPutRetries;

    for (const i of pending) {
      const label = shardLabel(i);
      try {
        const chunkEnc = await encryptShard(i);
        const addr = await putChunk(chunkEnc, {
          retries,
          timeoutMs: putTimeoutMs,
          verifyTimeoutMs,
          backoffBaseMs,
          socketResetDelayMs,
          onRetry: ({ attempt, maxRetries, delayMs }) => {
            onStatusChange({
              code,
              status: 'freenet-uploading-chunks',
              message: `Shard ${i + 1}/${totalShards} [${label}] timed out — retry ${attempt}/${maxRetries} in ${Math.round(delayMs / 1000)}s...`,
            });
          },
        });

        chunkAddrs[i] = addr;
        uploadedCount++;
        const percent = Math.round((uploadedCount / totalShards) * 100);

        onProgress({
          progress: percent,
          loaded: Math.min(uploadedCount * fecResult.shardSize, fileSize),
          total: fileSize,
          chunkIndex: uploadedCount,
          totalChunks: totalShards,
        });
        onStatusChange({
          code,
          status: 'freenet-uploading-chunks',
          message: `Uploading Freenet shard ${uploadedCount}/${totalShards} [${label}] (${percent}%)`,
        });
      } catch (err) {
        if ((err.retryable || isRetryablePutError(err)) && pass < deferredPasses) {
          deferred.push(i);
          onStatusChange({
            code,
            status: 'freenet-uploading-chunks',
            warning: true,
            message: `⚠️ Shard ${i + 1}/${totalShards} [${label}] timed out; deferring to retry queue (${deferred.length} deferred)`,
          });
        } else if (pass === deferredPasses && (err.retryable || isRetryablePutError(err))) {
          failedFinal.push({ index: i, label, error: err });
        } else {
          throw err;
        }
      }
    }

    if (failedFinal.length > 0) {
      const firstErr = failedFinal[0].error;
      throw new Error(
        `Failed to upload ${failedFinal.length} shard(s) to Freenet after ${deferredPasses + 1} passes (${firstErr.message || firstErr})`
      );
    }

    pending = deferred;
  }

  onStatusChange({
    code,
    status: 'freenet-publishing-manifest',
    message: 'Publishing resilient transfer manifest to Freenet channel...',
  });

  const manifest = {
    v: 2,
    filename: filename || file.name || 'file.bin',
    size: fileSize,
    type: type || file.type || 'application/octet-stream',
    lastModified: lastModified || file.lastModified || Date.now(),
    chunkSize: fecResult.shardSize,
    totalChunks: totalShards,
    fec: {
      enabled: true,
      k: numDataShards,
      m: numParityShards,
      total: totalShards,
      originalSize: fileSize,
      shardSize: fecResult.shardSize,
    },
    chunks: chunkAddrs,
    salt: toB64(salt),
    iv: toB64(baseIv),
    createdAt: Date.now(),
  };

  const manifestBytes = new TextEncoder().encode(JSON.stringify(manifest));
  const manifestIv = crypto.getRandomValues(new Uint8Array(12));
  const manifestEnc = new Uint8Array(
    await subtle.encrypt({ name: 'AES-GCM', iv: manifestIv }, aesKey, manifestBytes)
  );

  const manifestEnvelope = {
    salt: toB64(salt),
    iv: toB64(manifestIv),
    data: toB64(manifestEnc),
  };

  await publishChannel(
    code,
    {
      manifest: JSON.stringify(manifestEnvelope),
      updated_at: Date.now(),
    },
    {
      retries: finalPassPutRetries,
      timeoutMs: putTimeoutMs,
      verifyTimeoutMs,
      backoffBaseMs,
      socketResetDelayMs,
      onRetry: ({ attempt, maxRetries, delayMs }) => {
        onStatusChange({
          code,
          status: 'freenet-publishing-manifest',
          warning: true,
          message: `⚠️ Publishing manifest timed out — retry ${attempt}/${maxRetries} in ${Math.round(delayMs / 1000)}s...`,
        });
      },
    }
  );

  onStatusChange({
    code,
    status: 'sent',
    message: 'File encrypted & published to Freenet network with FEC redundancy!',
  });

  return { code, manifest, chunkAddrs };
}

/**
 * Resolve, download, and decrypt a file from Freenet using the mnemonic code.
 * Seamlessly handles resilient Reed-Solomon FEC reconstruction.
 */
export async function receiveViaFreenet(
  code,
  { onProgress = () => {}, onStatusChange = () => {} } = {}
) {
  const subtle = getSubtleCrypto();
  onStatusChange({
    code,
    status: 'freenet-resolving-manifest',
    message: 'Resolving file manifest on Freenet...',
  });

  let channelState = await getChannel(code);
  let attempts = 0;
  while (!channelState?.manifest && attempts < 15) {
    attempts++;
    await new Promise((r) => setTimeout(r, 1500));
    channelState = await getChannel(code);
  }

  if (!channelState?.manifest) {
    throw new Error(`No file found on Freenet for sync code "${code}".`);
  }

  const envelope = JSON.parse(channelState.manifest);
  const manifestIv = fromB64(envelope.iv);
  const manifestCipher = fromB64(envelope.data);

  const salt = envelope.salt ? fromB64(envelope.salt) : deriveChannelParams(code).subarray(0, 16);
  const aesKey = await deriveKeyFromCode(code, salt);

  let manifest;
  try {
    const plainManifestBytes = await subtle.decrypt(
      { name: 'AES-GCM', iv: manifestIv },
      aesKey,
      manifestCipher
    );
    manifest = JSON.parse(new TextDecoder().decode(plainManifestBytes));
  } catch (e) {
    throw new Error('Unable to decrypt manifest: invalid or corrupted sync code.');
  }

  const { filename, size, type, chunks, iv: baseIvB64, fec } = manifest;
  const baseIv = fromB64(baseIvB64);
  const totalChunks = chunks.length;
  const isFec = Boolean(fec && fec.enabled);
  const totalShards = isFec ? (fec?.total || totalChunks) : totalChunks;
  const targetK = isFec ? fec.k : totalChunks;

  onStatusChange({
    code,
    status: 'freenet-downloading-chunks',
    message: isFec
      ? `Downloading from Freenet (need any ${targetK} of ${totalChunks} resilient shards)...`
      : `Downloading & decrypting (0/${totalChunks} chunks)...`,
    fileInfo: { filename, size, type },
  });

  const receivedShards = [];
  const independentIndices = new Set();
  const failedShards = [];

  // Fetch shards in parallel (a few in flight): one dead shard costs a 20s timeout, not 20s of everyone's time.
  // Random order (parity included) so rarely-read parity shards stay warm on peers instead of aging out.
  // Partition legacy overflow shards (>= 256, which duplicate shard 0) after 0..255 so they are only fetched if needed.
  const shuffle = (arr) => {
    for (let i = arr.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
  };
  const primaryLimit = isFec ? Math.min(totalChunks, 256) : totalChunks;
  const primaryOrder = shuffle(Array.from({ length: primaryLimit }, (_, i) => i));
  const overflowOrder = shuffle(
    Array.from({ length: Math.max(0, totalChunks - primaryLimit) }, (_, i) => primaryLimit + i)
  );
  const order = [...primaryOrder, ...overflowOrder];
  let next = 0;
  const fetchShard = async (i) => {
    const addr = chunks[i];
    const chunkIv = makeChunkIv(baseIv, i);
    const effectiveIndex = isFec && i >= 256 ? 0 : i;
    const isParityShard = isFec && i >= targetK;
    const shardLabel = isFec
      ? (isParityShard ? `Parity shard #${i - targetK + 1}/${fec.m}` : `Data shard #${i + 1}/${targetK}`)
      : `Chunk #${i + 1}/${totalChunks}`;

    try {
      const chunkEnc = await getChunk(addr);
      const chunkPlain = new Uint8Array(
        await subtle.decrypt({ name: 'AES-GCM', iv: chunkIv }, aesKey, chunkEnc)
      );
      independentIndices.add(effectiveIndex);
      receivedShards.push({
        index: effectiveIndex,
        rawIndex: i,
        data: chunkPlain,
        isParity: isFec && effectiveIndex >= targetK,
      });

      const retrievedCount = isFec ? independentIndices.size : receivedShards.length;
      const percent = Math.min(100, Math.round((retrievedCount / targetK) * 100));
      onProgress({
        progress: percent,
        loaded: Math.min(retrievedCount * (fec?.shardSize || CHUNK_SIZE), size),
        total: size,
        chunkIndex: retrievedCount,
        totalChunks: targetK,
        failedCount: failedShards.length,
      });
      onStatusChange({
        code,
        status: 'freenet-downloading-chunks',
        message: isFec
          ? `Retrieved ${shardLabel} [${retrievedCount}/${targetK} required, ${percent}%]${failedShards.length > 0 ? ` · ⚠️ ${failedShards.length} missed` : ''}`
          : `Downloading from Freenet: ${retrievedCount}/${totalChunks} (${percent}%)`,
        stats: {
          retrieved: retrievedCount,
          required: targetK,
          total: totalChunks,
          failed: failedShards.length,
        },
      });
    } catch (err) {
      failedShards.push({ index: i, isParity: isParityShard, error: err.message });
      console.warn(`[FreeHole FEC] Shard ${i} unavailable (${err.message}). Resilient parity will compensate.`);
      const retrievedCount = isFec ? independentIndices.size : receivedShards.length;
      onStatusChange({
        code,
        status: 'freenet-downloading-chunks',
        warning: true,
        message: isFec
          ? `⚠️ ${shardLabel} unreachable on peer (${err.message || 'timed out'}). Parity will compensate (${failedShards.length} missed so far).`
          : `⚠️ Chunk #${i + 1} unavailable.`,
        stats: {
          retrieved: retrievedCount,
          required: targetK,
          total: totalChunks,
          failed: failedShards.length,
        },
      });
    }
  };
  const worker = async () => {
    // Under FEC, K independent shards are mathematically enough; stop launching new fetches once we have them.
    while (next < totalChunks && !(isFec && independentIndices.size >= targetK)) {
      await fetchShard(order[next++]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(GET_CONCURRENCY, totalChunks) }, worker));

  let finalBytes;
  let fecReport = null;

  if (isFec) {
    if (independentIndices.size < targetK) {
      throw new Error(
        `Failed to reconstruct file: only ${independentIndices.size}/${targetK} shards available on Freenet (${failedShards.length} shards unreachable).`
      );
    }

    const receivedIndices = new Set(receivedShards.map((s) => s.index));
    const missingDataIndices = [];
    for (let d = 0; d < targetK; d++) {
      if (!receivedIndices.has(d)) {
        missingDataIndices.push(d);
      }
    }
    const parityShardsUsed = receivedShards.filter((s) => s.index >= targetK).length;
    const hasRecovered = missingDataIndices.length > 0;

    fecReport = {
      recovered: hasRecovered,
      missingDataCount: missingDataIndices.length,
      missingDataIndices,
      parityShardsUsed,
      totalShards,
      targetK,
      intactDataShards: targetK - missingDataIndices.length,
      failedShardsCount: failedShards.length,
    };

    if (hasRecovered) {
      onStatusChange({
        code,
        status: 'freenet-reconstructing',
        message: `🔄 Reed-Solomon Reconstruction: ${missingDataIndices.length} data shard(s) missing from network. Restoring bit-for-bit using ${parityShardsUsed} parity shard(s)...`,
        fecReport,
      });
    }

    finalBytes = decodeFEC(receivedShards, fec);

    // Self-heal: shards that timed out are rebuilt and re-put. Encryption is deterministic per shard
    // (fixed IV), so the ciphertext hashes to the same address the manifest already points at.
    if (failedShards.length > 0) {
      const restoredDataShards = Array.from({ length: targetK }, (_, d) => {
        const s = new Uint8Array(fec.shardSize);
        const start = d * fec.shardSize;
        if (start < finalBytes.byteLength) {
          s.set(finalBytes.subarray(start, Math.min(start + fec.shardSize, finalBytes.byteLength)));
        }
        return { index: d, data: s };
      });
      let repaired = 0;
      for (const f of failedShards) {
        try {
          const plain = regenerateShard(restoredDataShards, f.index, fec);
          const enc = new Uint8Array(
            await subtle.encrypt({ name: 'AES-GCM', iv: makeChunkIv(baseIv, f.index) }, aesKey, plain)
          );
          if ((await putChunk(enc)) === chunks[f.index]) repaired++;
        } catch (e) {
          console.warn(`[FreeHole FEC] Repair of shard ${f.index} failed: ${e.message}`);
        }
      }
      fecReport.repairedShards = repaired;
    }
  } else {
    // Legacy fallback without FEC
    if (receivedShards.length < totalChunks) {
      throw new Error(`Failed to download legacy file: ${totalChunks - receivedShards.length} chunks missing.`);
    }
    const downloadedBytes = new Uint8Array(size);
    let offset = 0;
    for (let i = 0; i < totalChunks; i++) {
      const shard = receivedShards.find((s) => s.index === i);
      if (!shard) throw new Error(`Missing chunk #${i}`);
      downloadedBytes.set(shard.data, offset);
      offset += shard.data.byteLength;
    }
    finalBytes = downloadedBytes;
  }

  const completionMessage = isFec
    ? (fecReport?.recovered
        ? `✅ File 100% restored! Recovered ${fecReport.missingDataCount} missing data shard(s) via Reed-Solomon FEC (${fecReport.parityShardsUsed} parity shards used).`
        : `✅ File downloaded with 100% data integrity! All ${targetK} original data shards intact (0 lost).`)
    : 'File successfully downloaded and decrypted from Freenet!';

  onStatusChange({
    code,
    status: 'completed',
    message: completionMessage,
    fecReport,
  });

  return {
    filename,
    size,
    type,
    data: finalBytes,
    message: completionMessage,
    fecReport,
    file:
      typeof File !== 'undefined'
        ? new File([finalBytes], filename, { type })
        : null,
  };
}
