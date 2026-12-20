import type { PrivacyPolicyConfig } from '../types';
import type {
  CanonicalPolicySnapshot,
  GatewayFailureReasonCode,
  UnifiedObservationInput,
} from './types';

const POLICY_KEYS: ReadonlyArray<keyof PrivacyPolicyConfig> = [
  'protectApiKeys',
  'protectEmails',
  'protectFinancial',
  'protectIpAddresses',
  'protectPhones',
  'redactUncertain',
];

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// Minimal pure-TypeScript SHA-256 (UTF-8) so policy fingerprinting is deterministic,
// synchronous, and works identically in both browser and Node without external deps.
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(value: number, bits: number): number {
  return (value >>> bits) | (value << (32 - bits));
}

function sha256Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;

  const view = new DataView(buf.buffer);
  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  view.setUint32(paddedLen - 8, highBits, false);
  view.setUint32(paddedLen - 4, lowBits, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((n) => n.toString(16).padStart(8, '0'))
    .join('');
}

export function createCanonicalPolicySnapshot(
  rawPolicy: unknown
): { ok: true; snapshot: CanonicalPolicySnapshot } | { ok: false; code: GatewayFailureReasonCode; message: string } {
  if (!isPlainObject(rawPolicy)) {
    return {
      ok: false,
      code: 'INVALID_POLICY_SNAPSHOT',
      message: 'Privacy policy snapshot must be a plain object.',
    };
  }

  const normalized: Record<string, boolean> = {};
  for (const key of POLICY_KEYS) {
    const val = rawPolicy[key];
    if (typeof val !== 'boolean') {
      return {
        ok: false,
        code: 'INVALID_POLICY_SNAPSHOT',
        message: `Privacy policy field "${key}" must be a boolean.`,
      };
    }
    normalized[key] = val;
  }

  // Reject unexpected extra policy fields so caller cannot smuggle unverified toggles
  for (const key of Object.keys(rawPolicy)) {
    if (!POLICY_KEYS.includes(key as keyof PrivacyPolicyConfig)) {
      return {
        ok: false,
        code: 'INVALID_POLICY_SNAPSHOT',
        message: 'Privacy policy snapshot contains an unexpected field.',
      };
    }
  }

  const canonicalJson = JSON.stringify({
    protectApiKeys: normalized.protectApiKeys,
    protectEmails: normalized.protectEmails,
    protectFinancial: normalized.protectFinancial,
    protectIpAddresses: normalized.protectIpAddresses,
    protectPhones: normalized.protectPhones,
    redactUncertain: normalized.redactUncertain,
  });

  const policy = Object.freeze({
    protectEmails: normalized.protectEmails,
    protectPhones: normalized.protectPhones,
    protectFinancial: normalized.protectFinancial,
    protectApiKeys: normalized.protectApiKeys,
    protectIpAddresses: normalized.protectIpAddresses,
    redactUncertain: normalized.redactUncertain,
  });

  const snapshot: CanonicalPolicySnapshot = Object.freeze({
    policy,
    canonicalJson,
    fingerprint: `sha256:${sha256Hex(canonicalJson)}`,
  });

  return { ok: true, snapshot };
}

export function validateObservationInput(
  input: UnifiedObservationInput
):
  | { ok: true; policySnapshot: CanonicalPolicySnapshot }
  | { ok: false; code: GatewayFailureReasonCode; message: string } {
  if (!isPlainObject(input)) {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: 'Observation input must be a plain object.',
    };
  }

  if (typeof input.sessionId !== 'string' || !input.sessionId.trim()) {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: 'Observation requires a non-empty sessionId.',
    };
  }

  if (typeof input.observationId !== 'string' || !input.observationId.trim()) {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: 'Observation requires a non-empty observationId.',
    };
  }

  if (typeof input.capturedAt !== 'string' || Number.isNaN(Date.parse(input.capturedAt))) {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: 'Observation requires a valid ISO-8601 capturedAt timestamp.',
    };
  }

  if (typeof input.policyVersion !== 'string' || !input.policyVersion.trim()) {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: 'Observation requires a non-empty policyVersion label.',
    };
  }

  if (
    input.timeoutMs !== undefined &&
    (typeof input.timeoutMs !== 'number' || !Number.isFinite(input.timeoutMs) || input.timeoutMs <= 0)
  ) {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: 'Observation timeoutMs must be a positive finite number.',
    };
  }

  const policyCheck = createCanonicalPolicySnapshot(input.policy);
  if (!policyCheck.ok) return policyCheck;

  if (!input.screenshot) {
    return {
      ok: false,
      code: 'MISSING_VISUAL_INPUT',
      message: 'Screenshot image is required for unified observation verification.',
    };
  }

  if (
    typeof input.screenshot.width !== 'number' ||
    typeof input.screenshot.height !== 'number' ||
    input.screenshot.width <= 0 ||
    input.screenshot.height <= 0
  ) {
    return {
      ok: false,
      code: 'MISSING_VISUAL_INPUT',
      message: 'Screenshot payload has invalid image dimensions.',
    };
  }

  if (input.accessibilityTree === null || input.accessibilityTree === undefined) {
    return {
      ok: false,
      code: 'MISSING_ACCESSIBILITY_INPUT',
      message: 'Accessibility tree is required for unified observation verification.',
    };
  }

  return { ok: true, policySnapshot: policyCheck.snapshot };
}
