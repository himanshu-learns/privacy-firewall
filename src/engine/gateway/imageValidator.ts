/**
 * Strict, pure-TypeScript PNG data URI validator (browser & Node compatible).
 *
 * Security goals (R3 + R4 + R4.2):
 * - Accept ONLY canonical base64 PNG data URIs (`data:image/png;base64,...`).
 * - Reject HTTP/HTTPS/blob/file/javascript/SVG/JPEG/other schemes and whitespace.
 * - Validate canonical base64 encoding (including unused padding bits) and PNG magic signature
 *   even on the synchronous fast-path check (`isSafePngDataUriFormat`).
 * - Enforce bounded encoded byte, dimension, pixel, and decompressed scanline limits.
 * - Decode and verify PNG signature, chunk bounds, IEEE 802.3 CRC-32 per chunk,
 *   IHDR validity & exact dimension match, safe chunk allowlist (rejecting `tEXt`, `iTXt`,
 *   `zTXt`, `eXIf`, `tIME`, and unknown ancillary chunks), canonical privacy restriction
 *   allowing `PLTE` only for indexed-color PNGs (`colorType === 3`), `cHRM` coordinate/sum/triangle
 *   validity and `sRGB`/`gAMA`/`cHRM` consistency (W3C PNG Spec 3rd Ed 11.3.2.1 / 11.3.2.4),
 *   contiguous non-empty `IDAT` stream, RFC 1950 zlib header sanity, and a terminating
 *   zero-length `IEND` chunk with zero trailing bytes.
 * - Asynchronously decompress `IDAT` via native `DecompressionStream('deflate')` with a strict
 *   output cap equal to the exact expected PNG scanline byte length, verifying valid filter bytes (0..4)
 *   for both non-interlaced and Adam7 interlaced PNGs.
 */

export const PNG_DATA_URI_PREFIX = 'data:image/png;base64,';
export const MAX_SANITIZED_PNG_DATA_URL_LENGTH = 32 * 1024 * 1024;
export const MAX_SANITIZED_PNG_BYTES = 24 * 1024 * 1024;
export const MAX_SANITIZED_IMAGE_DIMENSION = 16_384;
export const MAX_SANITIZED_IMAGE_PIXELS = 40_000_000;
export const MAX_DECOMPRESSED_PNG_BYTES = 160 * 1024 * 1024;

const PNG_SIGNATURE = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const BASE64_REGEX = /^[A-Za-z0-9+/]+={0,2}$/;

const ALLOWED_BIT_DEPTHS_BY_COLOR_TYPE: Readonly<Record<number, ReadonlySet<number>>> = {
  0: new Set([1, 2, 4, 8, 16]), // Grayscale
  2: new Set([8, 16]), // Truecolor
  3: new Set([1, 2, 4, 8]), // Indexed-color
  4: new Set([8, 16]), // Grayscale with alpha
  6: new Set([8, 16]), // Truecolor with alpha
};

const SAMPLES_PER_PIXEL_BY_COLOR_TYPE: Readonly<Record<number, number>> = {
  0: 1,
  2: 3,
  3: 1,
  4: 2,
  6: 4,
};

/**
 * Explicitly allow only safe structural and color-management PNG chunks.
 * All text/metadata chunks (`tEXt`, `iTXt`, `zTXt`, `eXIf`, `tIME`, etc.) and any
 * unrecognized ancillary chunks are rejected to prevent hidden sensitive data leakage.
 *
 * Note on `PLTE`: Although optional `PLTE` chunks are syntactically legal on truecolor
 * PNGs (`colorType` 2 and 6) per the PNG specification, sanitized outputs deliberately
 * restrict `PLTE` to indexed-color PNGs (`colorType === 3`) as a canonical privacy policy
 * so unused palettes cannot carry covert arbitrary bytes (R4.1-AUD-03).
 */
const ALLOWED_PNG_CHUNK_TYPES: ReadonlySet<string> = new Set([
  'IHDR',
  'PLTE',
  'tRNS',
  'sRGB',
  'gAMA',
  'cHRM',
  'pHYs',
  'bKGD',
  'IDAT',
  'IEND',
]);

// Canonical sRGB chromaticity values (scaled by 100,000) per W3C PNG Spec 3rd Ed 11.3.2.1 / 11.3.2.4.
const CANONICAL_SRGB_CHRM: readonly number[] = [
  31270, 32900, // white point (x, y)
  64000, 33000, // red (x, y)
  30000, 60000, // green (x, y)
  15000, 6000, // blue (x, y)
];
const CANONICAL_SRGB_GAMA = 45455;

// Adam7 interlace pass parameters: [xStart, yStart, xStep, yStep]
const ADAM7_PASSES: ReadonlyArray<readonly [number, number, number, number]> = [
  [0, 0, 8, 8],
  [4, 0, 8, 8],
  [0, 4, 4, 8],
  [2, 0, 4, 4],
  [0, 2, 2, 4],
  [1, 0, 2, 2],
  [0, 1, 1, 2],
];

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

function hasCanonicalBase64PaddingBits(b64: string): boolean {
  if (b64.length === 0 || b64.length % 4 !== 0 || !BASE64_REGEX.test(b64)) {
    return false;
  }
  const len = b64.length;
  if (b64.endsWith('==')) {
    const c1 = decodeBase64Char(b64.charCodeAt(len - 3));
    return c1 >= 0 && (c1 & 0x0f) === 0;
  }
  if (b64.endsWith('=')) {
    const c2 = decodeBase64Char(b64.charCodeAt(len - 2));
    return c2 >= 0 && (c2 & 0x03) === 0;
  }
  return true;
}

/**
 * Strictly decodes canonical padded base64 into bytes.
 * Rejects invalid characters, wrong length, malformed padding, and non-zero unused padding bits.
 */
function decodeStrictBase64(b64: string, maxBytes: number): Uint8Array | null {
  if (!hasCanonicalBase64PaddingBits(b64)) {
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
      if ((c1 & 0x0f) !== 0) return null;
      out[outIdx++] = (c0 << 2) | (c1 >>> 4);
      continue;
    }

    const c2 = decodeBase64Char(c2Raw);
    if (c2 < 0) return null;

    if (isLast && padding === 1) {
      if (c3Raw !== 61) return null;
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

function decodeBase64Prefix(b64Prefix: string): Uint8Array | null {
  if (b64Prefix.length < 12) return null;
  const out = new Uint8Array(9);
  let outIdx = 0;
  for (let i = 0; i < 12; i += 4) {
    const c0 = decodeBase64Char(b64Prefix.charCodeAt(i));
    const c1 = decodeBase64Char(b64Prefix.charCodeAt(i + 1));
    const c2 = decodeBase64Char(b64Prefix.charCodeAt(i + 2));
    const c3 = decodeBase64Char(b64Prefix.charCodeAt(i + 3));
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) return null;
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
 * Fast preliminary format guard only (NOT a full structural or privacy validator).
 * Validates PNG data URI prefix, canonical base64 length/padding bits, and the 8-byte PNG signature.
 *
 * Callers rendering or exporting untrusted PNG data URIs MUST also run
 * `validateSanitizedPngDataUrl()` (structural/CRC/chunk policy) and, at gateway boundaries,
 * `validateSanitizedPngDataUrlAsync()` (full bounded zlib decompression and filter verification).
 */
export function isSafePngDataUriFormat(dataUrl: unknown): dataUrl is string {
  if (typeof dataUrl !== 'string') return false;
  if (dataUrl.length <= PNG_DATA_URI_PREFIX.length) return false;
  if (dataUrl.length > MAX_SANITIZED_PNG_DATA_URL_LENGTH) return false;
  if (!dataUrl.startsWith(PNG_DATA_URI_PREFIX)) return false;
  const payload = dataUrl.slice(PNG_DATA_URI_PREFIX.length);
  // Minimum PNG (45 bytes) encodes to 60 base64 characters.
  if (payload.length < 60 || !hasCanonicalBase64PaddingBits(payload)) return false;
  const head = decodeBase64Prefix(payload.slice(0, 12));
  if (!head) return false;
  for (let i = 0; i < PNG_SIGNATURE.length; i++) {
    if (head[i] !== PNG_SIGNATURE[i]) return false;
  }
  return true;
}

interface ParsedPngMetadata {
  width: number;
  height: number;
  byteLength: number;
  bitDepth: number;
  colorType: number;
  interlace: number;
  bytes: Uint8Array;
  idatRanges: ReadonlyArray<{ start: number; end: number }>;
}

export type PngValidationResult =
  | {
      ok: true;
      width: number;
      height: number;
      byteLength: number;
      bitDepth: number;
      colorType: number;
      interlace: number;
    }
  | { ok: false; reason: string };

export type PngAsyncValidationResult =
  | {
      ok: true;
      width: number;
      height: number;
      byteLength: number;
      bitDepth: number;
      colorType: number;
      interlace: number;
      decompressedByteLength: number;
      bytes: Uint8Array;
    }
  | { ok: false; reason: string };

function computePngScanlineLayout(
  width: number,
  height: number,
  bitDepth: number,
  colorType: number,
  interlace: number
): { totalBytes: number; filterByteOffsets: number[] } {
  const samplesPerPixel = SAMPLES_PER_PIXEL_BY_COLOR_TYPE[colorType];
  const bitsPerPixel = samplesPerPixel * bitDepth;

  if (interlace === 0) {
    const scanlineBytes = Math.ceil((width * bitsPerPixel) / 8);
    const rowStride = 1 + scanlineBytes;
    const totalBytes = rowStride * height;
    const filterByteOffsets: number[] = [];
    for (let y = 0; y < height; y++) {
      filterByteOffsets.push(y * rowStride);
    }
    return { totalBytes, filterByteOffsets };
  }

  let totalBytes = 0;
  const filterByteOffsets: number[] = [];
  for (const [xStart, yStart, xStep, yStep] of ADAM7_PASSES) {
    if (width <= xStart || height <= yStart) continue;
    const passW = Math.floor((width - 1 - xStart) / xStep) + 1;
    const passH = Math.floor((height - 1 - yStart) / yStep) + 1;
    if (passW <= 0 || passH <= 0) continue;
    const rowStride = 1 + Math.ceil((passW * bitsPerPixel) / 8);
    for (let y = 0; y < passH; y++) {
      filterByteOffsets.push(totalBytes + y * rowStride);
    }
    totalBytes += rowStride * passH;
  }
  return { totalBytes, filterByteOffsets };
}

function validateZlibHeader(idatRanges: ReadonlyArray<{ start: number; end: number }>, bytes: Uint8Array): string | null {
  let totalIdatLen = 0;
  const firstSix = new Uint8Array(6);
  let copied = 0;

  for (const range of idatRanges) {
    const len = range.end - range.start;
    totalIdatLen += len;
    if (copied < 6 && len > 0) {
      const take = Math.min(6 - copied, len);
      firstSix.set(bytes.subarray(range.start, range.start + take), copied);
      copied += take;
    }
  }

  // Minimum RFC 1950 zlib stream: 2-byte header + >= 0 deflate bytes + 4-byte Adler-32 trailer.
  if (totalIdatLen < 6) {
    return 'Decoded PNG IDAT zlib stream is truncated.';
  }

  const cmf = firstSix[0];
  const flg = firstSix[1];
  const cm = cmf & 0x0f;
  const cinfo = (cmf >>> 4) & 0x0f;
  const fdict = (flg >>> 5) & 0x01;

  if (cm !== 8 || cinfo > 7) {
    return 'Decoded PNG IDAT does not contain a valid deflate zlib header.';
  }
  if (((cmf << 8) + flg) % 31 !== 0) {
    return 'Decoded PNG IDAT zlib header failed checksum validation.';
  }
  if (fdict !== 0) {
    return 'Decoded PNG IDAT zlib stream uses unsupported preset dictionary.';
  }

  return null;
}

function readUint16BE(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset] << 8) | bytes[offset + 1]) >>> 0;
}

function parseAndValidatePngInternal(
  dataUrl: unknown,
  expectedWidth: unknown,
  expectedHeight: unknown
): { ok: true; meta: ParsedPngMetadata } | { ok: false; reason: string } {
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
  let bitDepth = 0;
  let colorType = 0;
  let interlace = 0;
  let seenIhdr = false;
  let seenIdat = false;
  let closedIdatSequence = false;
  let seenIend = false;
  let seenPlte = false;
  let plteEntryCount = 0;
  let seenSrgb = false;
  let seenGama = false;
  let gamaValue = 0;
  let seenChrm = false;
  let chrmValues: number[] | null = null;
  let seenPhys = false;
  let seenBkgd = false;
  let seenTrns = false;
  const idatRanges: Array<{ start: number; end: number }> = [];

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

    if (!ALLOWED_PNG_CHUNK_TYPES.has(chunkType)) {
      return {
        ok: false,
        reason: `Decoded PNG contains disallowed ancillary or metadata chunk (${chunkType}).`,
      };
    }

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
      bitDepth = bytes[dataStart + 8];
      colorType = bytes[dataStart + 9];
      const compression = bytes[dataStart + 10];
      const filter = bytes[dataStart + 11];
      interlace = bytes[dataStart + 12];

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
    } else if (chunkType === 'PLTE') {
      // Canonical sanitized-output privacy policy (R4.1-AUD-03): optional PLTE on
      // truecolor PNGs (colorType 2 / 6) is spec-legal but deliberately disallowed so
      // unused palette entries cannot carry covert payloads.
      if (colorType !== 3) {
        return {
          ok: false,
          reason: 'Decoded PNG PLTE chunk is only permitted for indexed-color (colorType 3) outputs.',
        };
      }
      if (seenIdat || seenPlte || seenBkgd || seenTrns) {
        return { ok: false, reason: 'Decoded PNG PLTE chunk is duplicated or out of order.' };
      }
      if (chunkLen === 0 || chunkLen % 3 !== 0 || chunkLen > 768) {
        return { ok: false, reason: 'Decoded PNG contains an invalid PLTE chunk length.' };
      }
      const entries = chunkLen / 3;
      if (entries > (1 << bitDepth)) {
        return {
          ok: false,
          reason: 'Decoded PNG PLTE entry count exceeds indexed color bit depth limit.',
        };
      }
      plteEntryCount = entries;
      seenPlte = true;
    } else if (chunkType === 'sRGB') {
      if (seenIdat || seenPlte || seenSrgb) {
        return { ok: false, reason: 'Decoded PNG sRGB chunk is duplicated or out of order.' };
      }
      if (chunkLen !== 1 || bytes[dataStart] > 3) {
        return { ok: false, reason: 'Decoded PNG sRGB chunk has invalid length or rendering intent.' };
      }
      seenSrgb = true;
    } else if (chunkType === 'gAMA') {
      if (seenIdat || seenPlte || seenGama) {
        return { ok: false, reason: 'Decoded PNG gAMA chunk is duplicated or out of order.' };
      }
      if (chunkLen !== 4) {
        return { ok: false, reason: 'Decoded PNG gAMA chunk must be exactly 4 bytes.' };
      }
      const gamma = readUint32BE(bytes, dataStart);
      if (gamma === 0 || gamma > 2_147_483_647) {
        return { ok: false, reason: 'Decoded PNG gAMA value is out of valid range.' };
      }
      gamaValue = gamma;
      seenGama = true;
    } else if (chunkType === 'cHRM') {
      if (seenIdat || seenPlte || seenChrm) {
        return { ok: false, reason: 'Decoded PNG cHRM chunk is duplicated or out of order.' };
      }
      if (chunkLen !== 32) {
        return { ok: false, reason: 'Decoded PNG cHRM chunk must be exactly 32 bytes.' };
      }
      const vals: number[] = [];
      for (let i = 0; i < 8; i++) {
        const val = readUint32BE(bytes, dataStart + i * 4);
        if (val > 100_000) {
          return { ok: false, reason: 'Decoded PNG cHRM chromaticity value is out of valid range.' };
        }
        vals.push(val);
      }
      const [whiteX, whiteY, redX, redY, greenX, greenY, blueX, blueY] = vals;
      if (whiteY === 0) {
        return { ok: false, reason: 'Decoded PNG cHRM white point y coordinate must be positive.' };
      }
      if (
        whiteX + whiteY > 100_000 ||
        redX + redY > 100_000 ||
        greenX + greenY > 100_000 ||
        blueX + blueY > 100_000
      ) {
        return { ok: false, reason: 'Decoded PNG cHRM chromaticity pair sum exceeds 1.0.' };
      }
      const twiceTriangleArea = (redX - blueX) * (greenY - blueY) - (greenX - blueX) * (redY - blueY);
      if (twiceTriangleArea === 0) {
        return { ok: false, reason: 'Decoded PNG cHRM RGB chromaticity primaries are collinear.' };
      }
      chrmValues = vals;
      seenChrm = true;
    } else if (chunkType === 'pHYs') {
      if (seenIdat || seenPhys) {
        return { ok: false, reason: 'Decoded PNG pHYs chunk is duplicated or out of order.' };
      }
      if (chunkLen !== 9) {
        return { ok: false, reason: 'Decoded PNG pHYs chunk must be exactly 9 bytes.' };
      }
      const ppuX = readUint32BE(bytes, dataStart);
      const ppuY = readUint32BE(bytes, dataStart + 4);
      const unit = bytes[dataStart + 8];
      if (ppuX === 0 || ppuY === 0 || ppuX > 2_147_483_647 || ppuY > 2_147_483_647 || (unit !== 0 && unit !== 1)) {
        return { ok: false, reason: 'Decoded PNG pHYs chunk contains invalid pixel dimension values.' };
      }
      seenPhys = true;
    } else if (chunkType === 'bKGD') {
      if (seenIdat || seenBkgd) {
        return { ok: false, reason: 'Decoded PNG bKGD chunk is duplicated or out of order.' };
      }
      const maxSample = (1 << bitDepth) - 1;
      if (colorType === 3) {
        if (!seenPlte || chunkLen !== 1 || bytes[dataStart] >= plteEntryCount) {
          return { ok: false, reason: 'Decoded PNG indexed bKGD chunk is invalid or precedes PLTE.' };
        }
      } else if (colorType === 0 || colorType === 4) {
        if (chunkLen !== 2 || readUint16BE(bytes, dataStart) > maxSample) {
          return { ok: false, reason: 'Decoded PNG grayscale bKGD chunk is invalid.' };
        }
      } else if (colorType === 2 || colorType === 6) {
        if (
          chunkLen !== 6 ||
          readUint16BE(bytes, dataStart) > maxSample ||
          readUint16BE(bytes, dataStart + 2) > maxSample ||
          readUint16BE(bytes, dataStart + 4) > maxSample
        ) {
          return { ok: false, reason: 'Decoded PNG RGB bKGD chunk is invalid.' };
        }
      }
      seenBkgd = true;
    } else if (chunkType === 'tRNS') {
      if (seenIdat || seenTrns) {
        return { ok: false, reason: 'Decoded PNG tRNS chunk is duplicated or out of order.' };
      }
      if (colorType === 4 || colorType === 6) {
        return { ok: false, reason: 'Decoded PNG tRNS chunk is prohibited for alpha color types.' };
      }
      const maxSample = (1 << bitDepth) - 1;
      if (colorType === 0) {
        if (chunkLen !== 2 || readUint16BE(bytes, dataStart) > maxSample) {
          return { ok: false, reason: 'Decoded PNG grayscale tRNS chunk is invalid.' };
        }
      } else if (colorType === 2) {
        if (
          chunkLen !== 6 ||
          readUint16BE(bytes, dataStart) > maxSample ||
          readUint16BE(bytes, dataStart + 2) > maxSample ||
          readUint16BE(bytes, dataStart + 4) > maxSample
        ) {
          return { ok: false, reason: 'Decoded PNG RGB tRNS chunk is invalid.' };
        }
      } else if (colorType === 3) {
        if (!seenPlte || chunkLen === 0 || chunkLen > plteEntryCount) {
          return { ok: false, reason: 'Decoded PNG indexed tRNS chunk is invalid or exceeds PLTE.' };
        }
      }
      seenTrns = true;
    } else if (chunkType === 'IDAT') {
      if (closedIdatSequence) {
        return { ok: false, reason: 'Decoded PNG IDAT chunks must be contiguous.' };
      }
      if (chunkLen > 0) {
        seenIdat = true;
        idatRanges.push({ start: dataStart, end: crcStart });
      }
    } else if (chunkType === 'IEND') {
      if (chunkLen !== 0) {
        return { ok: false, reason: 'Decoded PNG IEND chunk must have zero length.' };
      }
      seenIend = true;
      offset = nextOffset;
      break;
    } else if (seenIdat) {
      closedIdatSequence = true;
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
  if (colorType === 3 && !seenPlte) {
    return { ok: false, reason: 'Decoded indexed PNG is missing required PLTE chunk.' };
  }
  if (seenSrgb && seenGama && gamaValue !== CANONICAL_SRGB_GAMA) {
    return {
      ok: false,
      reason: 'Decoded PNG gAMA value is inconsistent with sRGB chunk.',
    };
  }
  if (seenSrgb && seenChrm && chrmValues) {
    for (let i = 0; i < CANONICAL_SRGB_CHRM.length; i++) {
      if (chrmValues[i] !== CANONICAL_SRGB_CHRM[i]) {
        return {
          ok: false,
          reason: 'Decoded PNG cHRM chromaticity values are inconsistent with sRGB chunk.',
        };
      }
    }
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

  const zlibHeaderErr = validateZlibHeader(idatRanges, bytes);
  if (zlibHeaderErr) {
    return { ok: false, reason: zlibHeaderErr };
  }

  return {
    ok: true,
    meta: {
      width: ihdrWidth,
      height: ihdrHeight,
      byteLength: bytes.length,
      bitDepth,
      colorType,
      interlace,
      bytes,
      idatRanges,
    },
  };
}

/**
 * Synchronous structural PNG validator (chunk allowlist, canonical `PLTE`/`cHRM`/`sRGB`/`gAMA`
 * rules, CRC-32, exact IHDR dimension match, contiguous `IDAT`, trailing bytes, and zlib header).
 * Suitable for memoized UI render gating and synchronous defensive checks.
 * Does NOT decompress `IDAT` — use `validateSanitizedPngDataUrlAsync()` at gateway acceptance boundaries.
 */
export function validateSanitizedPngDataUrl(
  dataUrl: unknown,
  expectedWidth: unknown,
  expectedHeight: unknown
): PngValidationResult {
  const parsed = parseAndValidatePngInternal(dataUrl, expectedWidth, expectedHeight);
  if (!parsed.ok) return parsed;
  const { width, height, byteLength, bitDepth, colorType, interlace } = parsed.meta;
  return { ok: true, width, height, byteLength, bitDepth, colorType, interlace };
}

/**
 * Authoritative asynchronous PNG validator (R4-2 / F-02 + R4.2):
 * runs all synchronous structural/chunk/CRC/metadata checks AND decompresses the
 * concatenated `IDAT` zlib stream using native `DecompressionStream('deflate')` with
 * an exact scanline byte budget and per-row filter-type validation.
 * Trailing zlib bytes or malformed deflate streams are rejected by `DecompressionStream`.
 */
export async function validateSanitizedPngDataUrlAsync(
  dataUrl: unknown,
  expectedWidth: unknown,
  expectedHeight: unknown
): Promise<PngAsyncValidationResult> {
  const parsed = parseAndValidatePngInternal(dataUrl, expectedWidth, expectedHeight);
  if (!parsed.ok) return parsed;

  const { width, height, byteLength, bitDepth, colorType, interlace, bytes, idatRanges } =
    parsed.meta;

  const layout = computePngScanlineLayout(width, height, bitDepth, colorType, interlace);
  if (!Number.isSafeInteger(layout.totalBytes) || layout.totalBytes <= 0) {
    return { ok: false, reason: 'Decoded PNG scanline size is invalid.' };
  }
  if (layout.totalBytes > MAX_DECOMPRESSED_PNG_BYTES) {
    return {
      ok: false,
      reason: 'Decoded PNG decompressed size exceeds maximum allowed safety limit.',
    };
  }

  if (typeof DecompressionStream === 'undefined') {
    return {
      ok: false,
      reason: 'Runtime does not support native DecompressionStream required for PNG verification.',
    };
  }

  // Concatenate contiguous IDAT payload slices.
  let totalIdatBytes = 0;
  for (const r of idatRanges) totalIdatBytes += r.end - r.start;
  const idatPayload = new Uint8Array(totalIdatBytes);
  let writePos = 0;
  for (const r of idatRanges) {
    idatPayload.set(bytes.subarray(r.start, r.end), writePos);
    writePos += r.end - r.start;
  }

  const ds = new DecompressionStream('deflate');
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  // Track exact filter-byte offsets while streaming so we never buffer unbounded output.
  const filterOffsets = layout.filterByteOffsets;
  let nextFilterIdx = 0;
  let totalDecompressed = 0;
  let streamError: string | null = null;

  const writePromise = (async () => {
    try {
      await writer.write(idatPayload);
      await writer.close();
    } catch {
      // Reader will observe stream failure cleanly.
    }
  })();

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      const chunkStart = totalDecompressed;
      const chunkEnd = chunkStart + value.byteLength;
      if (chunkEnd > layout.totalBytes) {
        streamError = 'Decoded PNG IDAT stream decompressed to more bytes than IHDR dimensions permit.';
        await reader.cancel().catch(() => undefined);
        break;
      }

      while (nextFilterIdx < filterOffsets.length) {
        const fOffset = filterOffsets[nextFilterIdx];
        if (fOffset >= chunkEnd) break;
        const filterByte = value[fOffset - chunkStart];
        if (filterByte > 4) {
          streamError = 'Decoded PNG scanline contains an invalid filter method byte.';
          await reader.cancel().catch(() => undefined);
          break;
        }
        nextFilterIdx += 1;
      }
      if (streamError) break;

      totalDecompressed = chunkEnd;
    }
  } catch {
    return {
      ok: false,
      reason: 'Decoded PNG IDAT zlib stream failed decompression verification.',
    };
  } finally {
    await writePromise.catch(() => undefined);
  }

  if (streamError) {
    return { ok: false, reason: streamError };
  }
  if (totalDecompressed !== layout.totalBytes) {
    return {
      ok: false,
      reason: 'Decoded PNG IDAT decompressed length does not match IHDR dimensions.',
    };
  }

  return {
    ok: true,
    width,
    height,
    byteLength,
    bitDepth,
    colorType,
    interlace,
    decompressedByteLength: totalDecompressed,
    bytes,
  };
}

export function byteArraysEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}
