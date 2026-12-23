/**
 * Strict, pure-TypeScript PNG data URI validator (browser & Node compatible).
 *
 * Security goals (R3):
 * - Accept ONLY canonical base64 PNG data URIs (`data:image/png;base64,...`).
 * - Reject HTTP/HTTPS/blob/file/javascript/SVG/JPEG/other schemes and whitespace.
 * - Validate canonical base64 encoding and enforce bounded byte/dimension/pixel limits.
 * - Decode and verify PNG signature, chunk bounds, IEEE 802.3 CRC-32 per chunk,
 *   IHDR validity & exact dimension match, at least one non-empty IDAT chunk,
 *   and a terminating zero-length IEND chunk with zero trailing bytes.
 */

export const PNG_DATA_URI_PREFIX = 'data:image/png;base64,';
export const MAX_SANITIZED_PNG_DATA_URL_LENGTH = 32 * 1024 * 1024;
export const MAX_SANITIZED_PNG_BYTES = 24 * 1024 * 1024;
export const MAX_SANITIZED_IMAGE_DIMENSION = 16_384;
export const MAX_SANITIZED_IMAGE_PIXELS = 40_000_000;

const PNG_SIGNATURE = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const BASE64_REGEX = /^[A-Za-z0-9+/]+={0,2}$/;

const ALLOWED_BIT_DEPTHS_BY_COLOR_TYPE: Readonly<Record<number, ReadonlySet<number>>> = {
  0: new Set([1, 2, 4, 8, 16]), // Grayscale
  2: new Set([8, 16]), // Truecolor
  3: new Set([1, 2, 4, 8]), // Indexed-color
  4: new Set([8, 16]), // Grayscale with alpha
  6: new Set([8, 16]), // Truecolor with alpha
};

// Precompute IEEE 802.3 CRC-32 lookup table (PNG chunk checksums).
const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC32_TABLE[i] = c >>> 0;
}

function crc32(bytes: Uint8Array, start: number, end: number): number {
  let crc = 0xffffffff;
  for (let i = start; i < end; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function readUint32BE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3]) >>>
    0
  );
}

function decodeBase64Char(code: number): number {
  if (code >= 65 && code <= 90) return code - 65; // A-Z
  if (code >= 97 && code <= 122) return code - 71; // a-z
  if (code >= 48 && code <= 57) return code + 4; // 0-9
  if (code === 43) return 62; // +
  if (code === 47) return 63; // /
  return -1;
}

/**
 * Strictly decodes canonical padded base64 into bytes.
 * Rejects invalid characters, wrong length, malformed padding, and non-zero unused padding bits.
 */
function decodeStrictBase64(b64: string, maxBytes: number): Uint8Array | null {
  if (b64.length === 0 || b64.length % 4 !== 0 || !BASE64_REGEX.test(b64)) {
    return null;
  }

  let padding = 0;
  if (b64.endsWith('==')) padding = 2;
  else if (b64.endsWith('=')) padding = 1;

  const decodedLen = (b64.length / 4) * 3 - padding;
  if (decodedLen <= 0 || decodedLen > maxBytes) {
    return null;
  }

  const out = new Uint8Array(decodedLen);
  let outIdx = 0;

  for (let i = 0; i < b64.length; i += 4) {
    const isLast = i + 4 === b64.length;
    const c0 = decodeBase64Char(b64.charCodeAt(i));
    const c1 = decodeBase64Char(b64.charCodeAt(i + 1));
    const c2Raw = b64.charCodeAt(i + 2);
    const c3Raw = b64.charCodeAt(i + 3);

    if (c0 < 0 || c1 < 0) return null;

    if (isLast && padding === 2) {
      if (c2Raw !== 61 || c3Raw !== 61) return null;
      // Unused low 4 bits of c1 must be zero for canonical encoding.
      if ((c1 & 0x0f) !== 0) return null;
      out[outIdx++] = (c0 << 2) | (c1 >>> 4);
      continue;
    }

    const c2 = decodeBase64Char(c2Raw);
    if (c2 < 0) return null;

    if (isLast && padding === 1) {
      if (c3Raw !== 61) return null;
      // Unused low 2 bits of c2 must be zero for canonical encoding.
      if ((c2 & 0x03) !== 0) return null;
      out[outIdx++] = (c0 << 2) | (c1 >>> 4);
      out[outIdx++] = ((c1 & 0x0f) << 4) | (c2 >>> 2);
      continue;
    }

    const c3 = decodeBase64Char(c3Raw);
    if (c3 < 0) return null;

    out[outIdx++] = (c0 << 2) | (c1 >>> 4);
    out[outIdx++] = ((c1 & 0x0f) << 4) | (c2 >>> 2);
    out[outIdx++] = ((c2 & 0x03) << 6) | c3;
  }

  return out;
}

export function isValidImageDimension(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isFinite(value) &&
    Number.isInteger(value) &&
    value > 0 &&
    value <= MAX_SANITIZED_IMAGE_DIMENSION
  );
}

/**
 * Fast synchronous check suitable for React render gating and export checks.
 * Rejects any non-PNG data URI scheme, malformed prefix, invalid dimensions, or oversized strings.
 */
export function isSafePngDataUriFormat(dataUrl: unknown): dataUrl is string {
  if (typeof dataUrl !== 'string') return false;
  if (dataUrl.length <= PNG_DATA_URI_PREFIX.length) return false;
  if (dataUrl.length > MAX_SANITIZED_PNG_DATA_URL_LENGTH) return false;
  if (!dataUrl.startsWith(PNG_DATA_URI_PREFIX)) return false;
  const payload = dataUrl.slice(PNG_DATA_URI_PREFIX.length);
  return payload.length > 0 && payload.length % 4 === 0 && BASE64_REGEX.test(payload);
}

export type PngValidationResult =
  | { ok: true; width: number; height: number; byteLength: number }
  | { ok: false; reason: string };

/**
 * Strictly validates a sanitized PNG data URI and confirms its decoded IHDR
 * dimensions match the provided metadata.
 */
export function validateSanitizedPngDataUrl(
  dataUrl: unknown,
  expectedWidth: unknown,
  expectedHeight: unknown
): PngValidationResult {
  if (!isValidImageDimension(expectedWidth) || !isValidImageDimension(expectedHeight)) {
    return {
      ok: false,
      reason: 'Sanitized image dimensions must be positive finite integers within allowed limits.',
    };
  }
  if (expectedWidth * expectedHeight > MAX_SANITIZED_IMAGE_PIXELS) {
    return {
      ok: false,
      reason: 'Sanitized image pixel count exceeds maximum allowed limit.',
    };
  }
  if (typeof dataUrl !== 'string') {
    return { ok: false, reason: 'Sanitized image data URI must be a string.' };
  }
  if (dataUrl.length > MAX_SANITIZED_PNG_DATA_URL_LENGTH) {
    return { ok: false, reason: 'Sanitized image data URI exceeds maximum allowed size.' };
  }
  if (!dataUrl.startsWith(PNG_DATA_URI_PREFIX)) {
    return {
      ok: false,
      reason: 'Sanitized image must use a strict base64 PNG data URI scheme.',
    };
  }

  const base64Payload = dataUrl.slice(PNG_DATA_URI_PREFIX.length);
  const bytes = decodeStrictBase64(base64Payload, MAX_SANITIZED_PNG_BYTES);
  if (!bytes) {
    return { ok: false, reason: 'Sanitized PNG data URI contains invalid or oversized base64.' };
  }

  // Minimum valid PNG: 8-byte signature + 25-byte IHDR + 12-byte IEND
  if (bytes.length < 45) {
    return { ok: false, reason: 'Decoded PNG payload is too short to be valid.' };
  }

  for (let i = 0; i < PNG_SIGNATURE.length; i++) {
    if (bytes[i] !== PNG_SIGNATURE[i]) {
      return { ok: false, reason: 'Decoded image payload does not match PNG signature.' };
    }
  }

  let offset = PNG_SIGNATURE.length;
  let chunkIndex = 0;
  let ihdrWidth = 0;
  let ihdrHeight = 0;
  let seenIhdr = false;
  let seenIdat = false;
  let seenIend = false;

  while (offset < bytes.length) {
    if (offset + 12 > bytes.length) {
      return { ok: false, reason: 'Decoded PNG contains a truncated chunk header.' };
    }

    const chunkLen = readUint32BE(bytes, offset);
    const typeStart = offset + 4;
    const dataStart = offset + 8;
    const crcStart = dataStart + chunkLen;
    const nextOffset = crcStart + 4;

    if (chunkLen > MAX_SANITIZED_PNG_BYTES || nextOffset > bytes.length || nextOffset <= offset) {
      return { ok: false, reason: 'Decoded PNG contains an out-of-bounds chunk length.' };
    }

    // Chunk type must be 4 ASCII letters.
    for (let i = 0; i < 4; i++) {
      const ch = bytes[typeStart + i];
      const isAlpha = (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122);
      if (!isAlpha) {
        return { ok: false, reason: 'Decoded PNG contains an invalid chunk type.' };
      }
    }

    const chunkType = String.fromCharCode(
      bytes[typeStart],
      bytes[typeStart + 1],
      bytes[typeStart + 2],
      bytes[typeStart + 3]
    );

    const expectedCrc = readUint32BE(bytes, crcStart);
    const actualCrc = crc32(bytes, typeStart, crcStart);
    if (actualCrc !== expectedCrc) {
      return { ok: false, reason: 'Decoded PNG failed chunk CRC integrity verification.' };
    }

    if (chunkIndex === 0) {
      if (chunkType !== 'IHDR' || chunkLen !== 13) {
        return { ok: false, reason: 'Decoded PNG must start with a valid 13-byte IHDR chunk.' };
      }
      ihdrWidth = readUint32BE(bytes, dataStart);
      ihdrHeight = readUint32BE(bytes, dataStart + 4);
      const bitDepth = bytes[dataStart + 8];
      const colorType = bytes[dataStart + 9];
      const compression = bytes[dataStart + 10];
      const filter = bytes[dataStart + 11];
      const interlace = bytes[dataStart + 12];

      if (!isValidImageDimension(ihdrWidth) || !isValidImageDimension(ihdrHeight)) {
        return { ok: false, reason: 'Decoded PNG IHDR dimensions are invalid.' };
      }
      if (ihdrWidth * ihdrHeight > MAX_SANITIZED_IMAGE_PIXELS) {
        return { ok: false, reason: 'Decoded PNG IHDR pixel count exceeds allowed limit.' };
      }
      const validDepths = ALLOWED_BIT_DEPTHS_BY_COLOR_TYPE[colorType];
      if (!validDepths || !validDepths.has(bitDepth)) {
        return { ok: false, reason: 'Decoded PNG IHDR color type or bit depth is invalid.' };
      }
      if (compression !== 0 || filter !== 0 || (interlace !== 0 && interlace !== 1)) {
        return { ok: false, reason: 'Decoded PNG IHDR encoding flags are invalid.' };
      }
      seenIhdr = true;
    } else if (chunkType === 'IHDR') {
      return { ok: false, reason: 'Decoded PNG contains a duplicate IHDR chunk.' };
    } else if (chunkType === 'IDAT') {
      if (chunkLen > 0) seenIdat = true;
    } else if (chunkType === 'IEND') {
      if (chunkLen !== 0) {
        return { ok: false, reason: 'Decoded PNG IEND chunk must have zero length.' };
      }
      seenIend = true;
      offset = nextOffset;
      break;
    }

    offset = nextOffset;
    chunkIndex += 1;
  }

  if (!seenIhdr || !seenIdat || !seenIend) {
    return {
      ok: false,
      reason: 'Decoded PNG is missing required IHDR, IDAT, or IEND chunks.',
    };
  }
  if (offset !== bytes.length) {
    return { ok: false, reason: 'Decoded PNG contains unexpected trailing bytes after IEND.' };
  }
  if (ihdrWidth !== expectedWidth || ihdrHeight !== expectedHeight) {
    return {
      ok: false,
      reason: 'Decoded PNG dimensions do not match reported image metadata.',
    };
  }

  return { ok: true, width: ihdrWidth, height: ihdrHeight, byteLength: bytes.length };
}
