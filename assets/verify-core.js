export const ENDPOINT_URL =
  'https://jwtkwlztbxbsaunwibbr.supabase.co/functions/v1/export-check';

export const MAX_FILE_BYTES = 100 * 1024 * 1024;

const CODE_REGEX = /^[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{16}$/;

export async function sha256Hex(arrayBuffer) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', arrayBuffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function normalizeCode(input) {
  if (typeof input !== 'string') return null;
  let value = input.trim();
  if (!value) return null;

  const vMatch = value.match(/\/v\/([^/?#]+)\/?$/i);
  if (vMatch) {
    value = vMatch[1];
  }

  const cleaned = value.replace(/[\s-]+/g, '').toUpperCase();
  if (!CODE_REGEX.test(cleaned)) return null;

  return `${cleaned.slice(0, 4)}-${cleaned.slice(4, 8)}-${cleaned.slice(8, 12)}-${cleaned.slice(12, 16)}`;
}

async function postCheck(payload, fetchFn = globalThis.fetch) {
  let response;
  try {
    response = await fetchFn(ENDPOINT_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  } catch {
    return { kind: 'error' };
  }

  if (!response) return { kind: 'error' };
  if (response.status === 429) return { kind: 'rate-limited' };
  if (response.status === 400) return { kind: 'bad-input' };
  if (response.status !== 200) return { kind: 'error' };

  try {
    const data = await response.json();
    if (!data || data.match !== true) {
      return { kind: 'no-match' };
    }
    return {
      kind: 'match',
      issuedAt: data.issuedAt,
      code: data.code,
      pages: data.pages,
    };
  } catch {
    return { kind: 'error' };
  }
}

export async function checkFile(file, fetchFn = globalThis.fetch) {
  if (!file || typeof file.arrayBuffer !== 'function') {
    return { kind: 'unreadable' };
  }
  if (typeof file.size === 'number' && file.size > MAX_FILE_BYTES) {
    return { kind: 'too-large' };
  }

  let buffer;
  try {
    buffer = await file.arrayBuffer();
  } catch {
    return { kind: 'unreadable' };
  }

  let hash;
  try {
    hash = await sha256Hex(buffer);
  } catch {
    return { kind: 'unreadable' };
  }

  return postCheck({ sha256: hash }, fetchFn);
}

export async function checkCode(code, fetchFn = globalThis.fetch) {
  const normalized = normalizeCode(code);
  if (!normalized) {
    return { kind: 'no-match' };
  }
  return postCheck({ code: normalized }, fetchFn);
}

export async function handleCodePath(pathname, fetchFn = globalThis.fetch) {
  if (typeof pathname !== 'string') {
    return { kind: 'no-match' };
  }
  const m = pathname.match(/^\/v\/([^/?#]+)\/?$/i);
  if (!m) {
    return { kind: 'no-match' };
  }
  return checkCode(m[1], fetchFn);
}

export function formatIssuedAt(isoString) {
  if (!isoString) return '';
  const dt = new Date(isoString);
  if (Number.isNaN(dt.getTime())) return String(isoString);
  try {
    return new Intl.DateTimeFormat('en-US', {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
      timeZoneName: 'short',
    }).format(dt);
  } catch {
    return dt.toLocaleString();
  }
}
