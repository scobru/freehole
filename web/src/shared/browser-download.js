export const SHELL_DOWNLOAD_MAX_BYTES = 10 * 1024 * 1024;
export const SHELL_DOWNLOAD_MAX_B64_CHARS = 14 * 1024 * 1024;
export const REVOKE_DELAY_MS = 60_000;
export const SHELL_ALLOWED_MIME = new Set([
  'application/json',
  'application/octet-stream',
  'text/plain',
  'text/csv',
]);

/**
 * Derive a non-opaque targetOrigin for parent.postMessage when framed by Freenet's gateway shell.
 */
export function getShellTargetOrigin(loc = globalThis.location) {
  const href = typeof loc?.href === 'string' ? loc.href : '';
  if (href.startsWith('http://') || href.startsWith('https://')) {
    try {
      const origin = new URL(href).origin;
      if (origin && origin !== 'null') {
        return origin;
      }
    } catch {
      // fall through
    }
  }
  return '*';
}

/**
 * Match Freenet gateway shell filename sanitization rules.
 */
export function sanitizeShellFilename(filename) {
  let name = String(filename ?? '').replace(/\0/g, '');
  const slash = name.lastIndexOf('/');
  if (slash >= 0) name = name.slice(slash + 1);
  const bslash = name.lastIndexOf('\\');
  if (bslash >= 0) name = name.slice(bslash + 1);
  while (name.charAt(0) === '.') name = name.slice(1);
  name = name.slice(0, 128);
  return name.length > 0 ? name : 'download';
}

/**
 * Normalize MIME type to the Freenet shell download proxy allowlist.
 */
export function normalizeShellMimeType(mimeType) {
  return typeof mimeType === 'string' && SHELL_ALLOWED_MIME.has(mimeType)
    ? mimeType
    : 'application/octet-stream';
}

/**
 * Stack-safe base64 encoding for binary payloads up to 10 MiB in both browser and Node.
 */
export function bytesToBase64(bytes) {
  const view =
    bytes instanceof Uint8Array
      ? bytes
      : bytes instanceof ArrayBuffer
        ? new Uint8Array(bytes)
        : ArrayBuffer.isView(bytes)
          ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
          : new Uint8Array(bytes);

  if (typeof Buffer !== 'undefined') {
    return Buffer.from(view).toString('base64');
  }

  const CHUNK = 0x8000;
  let binary = '';
  for (let i = 0; i < view.byteLength; i += CHUNK) {
    binary += String.fromCharCode.apply(null, view.subarray(i, i + CHUNK));
  }
  let encoded = btoa(binary).replace(/-/g, '+').replace(/_/g, '/');
  const remainder = encoded.length % 4;
  if (remainder > 1) {
    encoded += '='.repeat(4 - remainder);
  }
  return encoded;
}

/**
 * Return true when Freenet's outer shell download proxy should handle the file download.
 */
export function canUseShellDownload(blobSize, { isFreenet, hasParent }) {
  return Boolean(
    isFreenet &&
      hasParent &&
      typeof blobSize === 'number' &&
      blobSize >= 0 &&
      blobSize <= SHELL_DOWNLOAD_MAX_BYTES
  );
}

/**
 * Forward a download payload to Freenet's outer shell so Firefox does not drop opaque-origin blob downloads.
 */
export function triggerShellDownload({
  bytes,
  filename,
  mimeType,
  parentWindow,
  targetOrigin = '*',
}) {
  if (!parentWindow || typeof parentWindow.postMessage !== 'function') {
    return false;
  }
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (view.byteLength > SHELL_DOWNLOAD_MAX_BYTES) {
    return false;
  }
  const base64 = bytesToBase64(view);
  if (base64.length > SHELL_DOWNLOAD_MAX_B64_CHARS) {
    return false;
  }
  parentWindow.postMessage(
    {
      __freenet_shell__: true,
      type: 'download',
      filename: sanitizeShellFilename(filename),
      base64,
      mimeType: normalizeShellMimeType(mimeType),
    },
    targetOrigin
  );
  return true;
}

/**
 * Trigger a browser download via <a download> and defer URL revocation so Firefox can read the blob.
 */
export function triggerAnchorDownload(
  blob,
  filename,
  {
    doc = typeof document !== 'undefined' ? document : null,
    urlApi = typeof URL !== 'undefined' ? URL : null,
    setTimeoutFn = setTimeout,
    revokeDelayMs = REVOKE_DELAY_MS,
  } = {}
) {
  if (!blob || !doc || !urlApi) {
    return null;
  }
  const url = urlApi.createObjectURL(blob);
  const link = doc.createElement('a');
  link.href = url;
  link.download = filename || 'download';
  link.style.display = 'none';
  doc.body.appendChild(link);
  try {
    link.click();
  } finally {
    if (link.parentNode) {
      link.parentNode.removeChild(link);
    }
  }
  setTimeoutFn(() => {
    try {
      urlApi.revokeObjectURL(url);
    } catch {
      // ignore
    }
  }, revokeDelayMs);
  return url;
}
