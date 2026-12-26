import { detectSensitiveTextSpans } from '../detectors';
import type { PrivacyPolicyConfig } from '../types';
import type {
  CanonicalPolicySnapshot,
  GatewayFailureReasonCode,
  UnifiedObservationInput,
} from './types';

export const SAFE_IDENTIFIER_MAX_LENGTH = 128;
/**
 * Documented safe identifier format:
 * - Starts with ASCII alphanumeric
 * - Contains only ASCII letters, digits, '.', '_', ':', '-'
 * - Length 1..128, no consecutive '..' sequences
 * - Rejects emails ('@'), query/URL delimiters, whitespace, control chars,
 *   known credential prefixes/keywords, long non-UUID hex/opaque blobs,
 *   and sensitive text patterns detected by v0.1 detectors.
 */
export const SAFE_IDENTIFIER_REGEX = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Strict RFC 4122 UUIDv4 format for opaque correlation IDs at the future live
 * CUA (Computer-Use Agent) integration boundary.
 *
 * Future CUA integration policy (NOT enforced on existing synthetic demo IDs,
 * human-readable labels, or accessibility attributes):
 * - Require opaque CSPRNG UUIDv4 identifiers for `sessionId` and `observationId`
 *   when accepting observations from a live CUA runtime.
 * - Retain `validateSafeIdentifier()` and existing heuristic PII detectors as a
 *   secondary defense-in-depth layer rather than the sole boundary control.
 */
export const OPAQUE_UUID_V4_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function isOpaqueUuidV4(value: unknown): value is string {
  return typeof value === 'string' && OPAQUE_UUID_V4_REGEX.test(value);
}

export function validateOpaqueUuidV4Identifier(
  value: unknown,
  fieldName: 'sessionId' | 'observationId'
): { ok: true; value: string } | { ok: false; code: GatewayFailureReasonCode; message: string } {
  if (!isOpaqueUuidV4(value)) {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: `Future CUA boundary requires an opaque UUIDv4 ${fieldName} identifier.`,
    };
  }
  return { ok: true, value };
}

/**
 * Generates an opaque UUIDv4 identifier strictly via Web Crypto CSPRNG.
 * Returns `null` when `crypto.randomUUID` is unavailable, throws, or returns a
 * value that fails `isOpaqueUuidV4()` (never falls back to `Math.random`).
 */
export function generateOpaqueUuidV4(): string | null {
  try {
    const randomUuid = globalThis.crypto?.randomUUID;
    if (typeof randomUuid !== 'function') {
      return null;
    }
    const candidate = randomUuid.call(globalThis.crypto);
    return isOpaqueUuidV4(candidate) ? candidate : null;
  } catch {
    return null;
  }
}
/**
 * Strict RFC 3339 / ISO-8601 calendar timestamp policy (R4-10 / F-10):
 * - Rejects invalid calendar dates (month 00/13, Feb 31, etc.), hour 24:xx, minute/second 60+.
 * - Accepts UTC (`Z`) or real-world timezone offsets in range `-12:00` through `+14:00`
 *   (specifically rejecting impossible offsets like `+23:59`, `+14:30`, or `-13:00`).
 */
const ISO_8601_REGEX =
  /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(\.\d{1,9})?(Z|-(0\d|1[0-1]):[0-5]\d|-12:00|\+(0\d|1[0-3]):[0-5]\d|\+14:00)$/;

const CREDENTIAL_PREFIX_REGEX =
  /(^|[-_.:])(sk|pk|rk|gh[pousr]|github[-_]?pat|glpat|xox[baprs]|xapp|pat|jwt|npm|hf|sq0(?:atp|csp))[-_.:]/i;
const CLOUD_KEY_REGEX = /(akia|asia)[0-9a-z]{12,}|aiza[0-9a-z_-]{16,}|eyj[a-z0-9_-]{8,}/i;
const SENSITIVE_KEYWORD_REGEX =
  /(^|[-_.:])(password|passwd|pwd|secret|apikey|api[-_]?key|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|bearer|credential|private[-_]?key|client[-_]?secret|token|otp|cvv|ssn)($|[-_.:0-9])/i;
/**
 * Strong multi-character credential keywords caught when concatenated in camelCase or
 * prefixed/suffixed forms (e.g. `mySecret9911`, `userPassword1`, `apiKeyProdVal`, `bearerToken1`),
 * while avoiding common English false positives such as `secretary`, `secretariat`, and `cupbearer`
 * (R4-7 / F-07).
 *
 * Known heuristic limitations:
 * - Short opaque identifiers (< 16 chars) without known prefixes/keywords cannot be reliably
 *   distinguished from harmless slugs; callers should always pass opaque non-sensitive IDs.
 */
const ALWAYS_SECRET_CONCAT_REGEX =
  /(password|passwd|apikey|api[-_]?key|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|private[-_]?key|client[-_]?secret)/i;

const PLAUSIBLE_YEAR_SEGMENT_REGEX = /^(?:19\d{2}|20\d{2})$/;

const SENSITIVE_SIBLING_TOKEN_REGEX =
  /^(?:pass(?:wd|word|phrase)?|pwd|key|tok(?:en)?|auth|cred(?:s|ential)?|val(?:ue)?|secret|bearer|otp|pin|cvv|ssn)\d*$/i;

const COMPOUND_SENSITIVE_TOKEN_REGEX =
  /(?:pass(?:word|wd|phrase)|^(?:my|user|admin|session|login|card|csrf|db|access|app|api|auth|cred|client|server|priv|private|pub|public|tmp|temp|dev|prod|test|old|new|raw|enc|sec|sub|alt|bak|backup)(?:pass|passwd|pwd|key|tok|token|auth|cred|creds|otp|pin|cvv|ssn)\d*$|(?:key|token|tok|pass|pwd|cred|creds|auth|otp|pin|cvv|ssn)(?:val|value|key|tok|token|pass|pwd|auth|cred|creds|otp|pin|cvv|ssn)\d*$)/i;

const DIGIT_ADJACENT_SENSITIVE_TOKEN_REGEX =
  /^(?:token|tok|passwd|password|passphrase|pwd|pass|otp|cvv|ssn|pin|apikey|bearer|secret|key|auth|cred|credential|creds)$/i;

const CREDENTIAL_OWNER_PREFIXES: ReadonlySet<string> = new Set([
  'my',
  'user',
  'admin',
  'session',
  'login',
  'card',
  'csrf',
  'db',
  'access',
  'app',
  'api',
  'auth',
  'cred',
  'client',
  'server',
  'priv',
  'private',
  'secret',
  'oauth',
  'jwt',
]);

const SHORT_SENSITIVE_NOUNS: ReadonlySet<string> = new Set([
  'pass',
  'passwd',
  'password',
  'passphrase',
  'pwd',
  'tok',
  'token',
  'key',
  'auth',
  'cred',
  'creds',
  'credential',
  'otp',
  'pin',
  'cvv',
  'ssn',
]);

const NON_SECRET_KEY_PREFIXES: ReadonlySet<string> = new Set([
  'primary',
  'foreign',
  'cache',
  'sort',
  'partition',
  'index',
  'hash',
  'bucket',
  'lookup',
  'object',
  'group',
  'row',
  'node',
  'item',
  'composite',
  'surrogate',
  'natural',
  'unique',
  'cluster',
  'join',
  'merge',
]);

const BENIGN_EXEMPT_WORDS: ReadonlySet<string> = new Set([
  'secretary',
  'secretariat',
  'cupbearer',
]);

function isSensitiveCompanionToken(token: string): boolean {
  const lower = token.toLowerCase();
  if (BENIGN_EXEMPT_WORDS.has(lower)) return false;
  return SENSITIVE_SIBLING_TOKEN_REGEX.test(lower) || COMPOUND_SENSITIVE_TOKEN_REGEX.test(lower);
}

function splitCamelTokens(segment: string): string[] {
  return segment
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .replace(/([A-Za-z])(\d)/g, '$1 $2')
    .replace(/(\d)([A-Za-z])/g, '$1 $2')
    .split(/\s+/)
    .filter(Boolean);
}

/**
 * Token- and segment-aware check for concatenated credential keywords (R4.1-03 / R4.2).
 *
 * Security design:
 * - A benign word (`secretary`, `secretariat`, `cupbearer`) NEVER exempts the whole identifier;
 *   every delimiter-separated segment and camelCase token is inspected independently.
 * - Benign exemptions require exact word form (no embedded digits, no sensitive sibling or
 *   co-occurring camelCase/compound token such as `secretaryKey` or `cupbearer-authkey`,
 *   no preceding pure-numeric segment such as `99-secretary`, and no adjacent numeric suffix
 *   unless it is a plausible 4-digit year `^(?:19\d{2}|20\d{2})$` such as `secretary-2026`).
 * - Rejects camelCase/concatenated credential compounds with or without digits across segments
 *   (e.g. `userToken`, `myToken`, `sessionToken`, `csrfToken`, `sessionKey`, `userKey`,
 *   `myPass`, `adminPwd`, `userPin`, `loginOtp`, `cardCvv`, `mySsn`, `dbCreds`, `apiAuth`,
 *   `clientAuth`, `accessKey`, `authKey`, `userPassphrase`, `apiAuth1`, `sessionAuth99`)
 *   and delimiter-separated credential-owner/noun pairs (e.g. `my_pass_123`, `my_tok_99`,
 *   `user_key_99`).
 * - Preserves `secretary-notes-1`, `secretariat-doc-2`, `cupbearer-id`, `mySecretaryNotes`,
 *   `office-secretary-roster`, `secretary-meeting-2026`, `secretary-annual-report-2026`,
 *   `secretary-2026`, `secretary-1999`, `primaryKey1`, `foreignKey2`, `cacheKey1`, and `sortKey2`.
 *
 * Known heuristic limitations (explicitly documented):
 * - Short opaque identifiers (< 16 chars) without known prefixes, keywords, or case boundaries
 *   cannot be reliably distinguished from harmless slugs.
 * - Unusual lowercase-only concatenations or non-dictionary credential owner prefixes may not
 *   be detected; callers should always pass opaque non-sensitive identifiers (such as UUIDs).
 */
function hasConcatenatedSecretKeyword(value: string): boolean {
  if (ALWAYS_SECRET_CONCAT_REGEX.test(value)) return true;

  const segments = value.split(/[-_.:]+/).filter(Boolean);
  const tokensPerSegment = segments.map((seg) => splitCamelTokens(seg).map((t) => t.toLowerCase()));
  const hasSensitiveCompanionAnywhere = tokensPerSegment.some((tokens, segIdx) => {
    if (tokens.some((t) => isSensitiveCompanionToken(t))) return true;
    // Also inspect whole lowercased segment to defeat alternating-case evasion (e.g. `AuThKeY`).
    return isSensitiveCompanionToken(segments[segIdx].toLowerCase());
  });

  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    const lowerSeg = seg.toLowerCase();
    const tokens = tokensPerSegment[i];

    // Check compound credential tokens directly (catches camelCase/concatenated forms
    // with or without digits such as `userToken`, `myPass`, `dbCreds`, `apiAuth1`, `authKey`).
    if (COMPOUND_SENSITIVE_TOKEN_REGEX.test(lowerSeg)) {
      return true;
    }

    // Check adjacent delimiter-separated owner+sensitive-noun pairs (e.g. `my_pass_123`,
    // `my_tok_99`, `user_key_99`) without flagging schema terms like `primary-key-1`.
    if (i + 1 < segments.length) {
      const nextLower = segments[i + 1].toLowerCase();
      if (CREDENTIAL_OWNER_PREFIXES.has(lowerSeg) && SHORT_SENSITIVE_NOUNS.has(nextLower)) {
        return true;
      }
    }

    // Check strong credential/PII tokens paired with digits in camelCase/concatenated segments
    // (e.g. `userToken1`, `myToken99`, `sessionKey99`, `myPass123`, `adminPwd1`, `userPin99`,
    // `loginOtp1`, `cardCvv1`, `mySsn1`) without flagging unrelated words (`compass123`, `monkey99`)
    // or standard schema/index key names (`primaryKey1`, `foreignKey2`, `cacheKey1`, `sortKey2`).
    for (let t = 0; t < tokens.length; t++) {
      const tok = tokens[t];
      if (!DIGIT_ADJACENT_SENSITIVE_TOKEN_REGEX.test(tok)) continue;

      if (tok === 'key' && t > 0) {
        const otherAlphaTokens = tokens.filter((other, idx) => idx !== t && /[a-z]/.test(other));
        const allOtherAlphaAreNonSecretKeyPrefixes =
          otherAlphaTokens.length > 0 &&
          otherAlphaTokens.every((other) => NON_SECRET_KEY_PREFIXES.has(other));
        if (allOtherAlphaAreNonSecretKeyPrefixes && !hasSensitiveCompanionOutsideKeyToken(tokens, t)) {
          continue;
        }
      }

      const prevIsDigits = t > 0 && /^\d+$/.test(tokens[t - 1]);
      const nextIsDigits = t + 1 < tokens.length && /^\d+$/.test(tokens[t + 1]);
      const hasOtherAlphaToken = tokens.some((other, idx) => idx !== t && /[a-z]/.test(other));
      const segHasDigit = /\d/.test(seg);
      if (prevIsDigits || nextIsDigits || (hasOtherAlphaToken && segHasDigit)) {
        return true;
      }
    }

    // Check `secret` independently in every segment.
    if (lowerSeg.includes('secret')) {
      const exactBenignSeg = lowerSeg === 'secretary' || lowerSeg === 'secretariat';
      if (!exactBenignSeg) {
        const hasSecretTokenOutsideBenign = tokens.some(
          (t) => t.includes('secret') && t !== 'secretary' && t !== 'secretariat'
        );
        if (hasSecretTokenOutsideBenign) return true;

        // Handle alternating-case concatenated bypasses like `SeCrEtArYKeY` or `sEcReT123`.
        const remainder = lowerSeg.replace(/secretariat|secretary/g, '');
        if (remainder.includes('secret') || isSensitiveCompanionToken(remainder)) {
          return true;
        }
      }

      const hasDigitInSeg = /\d/.test(seg);
      const prevIsPureNumber = i - 1 >= 0 && /^\d+$/.test(segments[i - 1]);
      const nextSeg = i + 1 < segments.length ? segments[i + 1] : '';
      const nextIsPureNumber = nextSeg !== '' && /^\d+$/.test(nextSeg);
      const nextIsYear = nextIsPureNumber && PLAUSIBLE_YEAR_SEGMENT_REGEX.test(nextSeg);
      const nextIsDisallowedNumber = nextIsPureNumber && !nextIsYear;
      const yearFollowedByNonYearNumber =
        nextIsYear &&
        i + 2 < segments.length &&
        /^\d+$/.test(segments[i + 2]) &&
        !PLAUSIBLE_YEAR_SEGMENT_REGEX.test(segments[i + 2]);
      if (
        hasDigitInSeg ||
        prevIsPureNumber ||
        nextIsDisallowedNumber ||
        yearFollowedByNonYearNumber ||
        hasSensitiveCompanionAnywhere
      ) {
        return true;
      }
    }

    // Check `bearer` independently in every segment.
    if (lowerSeg.includes('bearer')) {
      if (lowerSeg !== 'cupbearer') {
        const hasBearerOutsideBenign = tokens.some(
          (t) => t.includes('bearer') && t !== 'cupbearer'
        );
        if (hasBearerOutsideBenign) return true;
        const remainder = lowerSeg.replace(/cupbearer/g, '');
        if (remainder.includes('bearer') || isSensitiveCompanionToken(remainder)) {
          return true;
        }
      }

      const hasDigitInSeg = /\d/.test(seg);
      const prevIsPureNumber = i - 1 >= 0 && /^\d+$/.test(segments[i - 1]);
      const nextSeg = i + 1 < segments.length ? segments[i + 1] : '';
      const nextIsPureNumber = nextSeg !== '' && /^\d+$/.test(nextSeg);
      const nextIsYear = nextIsPureNumber && PLAUSIBLE_YEAR_SEGMENT_REGEX.test(nextSeg);
      const nextIsDisallowedNumber = nextIsPureNumber && !nextIsYear;
      const yearFollowedByNonYearNumber =
        nextIsYear &&
        i + 2 < segments.length &&
        /^\d+$/.test(segments[i + 2]) &&
        !PLAUSIBLE_YEAR_SEGMENT_REGEX.test(segments[i + 2]);
      if (
        hasDigitInSeg ||
        prevIsPureNumber ||
        nextIsDisallowedNumber ||
        yearFollowedByNonYearNumber ||
        hasSensitiveCompanionAnywhere
      ) {
        return true;
      }
    }
  }

  return false;
}

function hasSensitiveCompanionOutsideKeyToken(tokens: string[], keyIndex: number): boolean {
  return tokens.some((tok, idx) => idx !== keyIndex && isSensitiveCompanionToken(tok));
}
const LONG_OPAQUE_RUN_REGEX = /[A-Za-z0-9]{28,}/;
const SEPARATOR_HEX_RUN_REGEX = /^[0-9a-f]{20,}$/i;
const CREDENTIAL_SPLIT_REGEX =
  /(^|[-_.:])(sk|pk|rk|gh[pousr]|glpat|xox[baprs]|xapp|pat|jwt|npm|hf)([-_.:](live|test|prod|dev|key|api))?[-_.:][a-z0-9]{8,}/i;

function computeShannonEntropy(str: string): number {
  if (str.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Heuristic check for opaque/high-entropy secret tokens inside identifier fields.
 *
 * Known heuristic limitations (documented by design to avoid excessive false positives):
 * - Very short undelimited random tokens (< 16 chars) without known prefixes or keywords
 *   (e.g. short alphanumeric session slugs) cannot be reliably distinguished from valid IDs.
 * - Callers should always pass opaque, non-sensitive identifiers (such as UUIDs).
 */
const STRICT_LOWERCASE_YEAR_SUFFIX_SLUG_REGEX =
  /^[a-z]+(?:[-_.:][a-z]+)*[-_.:](?:19\d{2}|20\d{2})$/;
const TRAILING_PLAUSIBLE_YEAR_REGEX = /[-_.:](?:19\d{2}|20\d{2})$/;

function hasHighEntropySecretPattern(value: string): boolean {
  // Strip a single trailing plausible 4-digit year segment ONLY on strictly lowercase
  // word-separated labels (e.g. `secretary-annual-report-2026`), preserving entropy checks
  // on mixed-case tokens, hex blobs, and strings with any other digits.
  const valueForEntropy = STRICT_LOWERCASE_YEAR_SUFFIX_SLUG_REGEX.test(value)
    ? value.replace(TRAILING_PLAUSIBLE_YEAR_REGEX, '')
    : value;
  const compact = valueForEntropy.replace(/[._:-]/g, '');
  if (compact.length < 16) return false;
  if (SEPARATOR_HEX_RUN_REGEX.test(compact)) return true;

  const hasLower = /[a-z]/.test(compact);
  const hasUpper = /[A-Z]/.test(compact);
  const hasDigit = /[0-9]/.test(compact);
  const classCount = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0);
  const digitCount = (compact.match(/[0-9]/g) ?? []).length;
  const entropy = computeShannonEntropy(compact);

  // Shorter undelimited/separator tokens (16..23 chars): require all 3 classes, >= 3 digits, and high entropy.
  if (compact.length < 24) {
    return hasLower && hasUpper && hasDigit && digitCount >= 3 && entropy >= 3.7;
  }

  if (classCount >= 2 && entropy >= 3.6) {
    // Allow readable descriptive lowercase+single-digit labels (e.g. policy names with words),
    // but flag token-like strings with multiple digits or mixed casing.
    if (hasUpper || digitCount >= 3) {
      return true;
    }
  }
  return false;
}

export const FALLBACK_SESSION_ID = 'invalid-session';
export const FALLBACK_OBSERVATION_ID = 'invalid-observation';
export const FALLBACK_POLICY_VERSION = 'invalid-policy-version';

const SNAPSHOT_KEYS: ReadonlyArray<keyof CanonicalPolicySnapshot> = [
  'policy',
  'canonicalJson',
  'fingerprint',
];

const POLICY_KEYS: ReadonlyArray<keyof PrivacyPolicyConfig> = [
  'protectApiKeys',
  'protectEmails',
  'protectFinancial',
  'protectIpAddresses',
  'protectPhones',
  'redactUncertain',
];

export function isStrictPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function validateSafeIdentifier(
  value: unknown,
  fieldName: 'sessionId' | 'observationId' | 'policyVersion'
): { ok: true; value: string } | { ok: false; code: GatewayFailureReasonCode; message: string } {
  if (typeof value !== 'string') {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: `Observation requires a valid safe ${fieldName} identifier.`,
    };
  }

  if (value.length === 0 || value.length > SAFE_IDENTIFIER_MAX_LENGTH) {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: `Observation ${fieldName} does not meet length requirements (1-${SAFE_IDENTIFIER_MAX_LENGTH} characters).`,
    };
  }

  if (!SAFE_IDENTIFIER_REGEX.test(value) || value.includes('..')) {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: `Observation ${fieldName} contains unsupported characters or invalid format.`,
    };
  }

  const isUuid = UUID_REGEX.test(value);
  if (!isUuid) {
    if (
      CREDENTIAL_PREFIX_REGEX.test(value) ||
      CREDENTIAL_SPLIT_REGEX.test(value) ||
      CLOUD_KEY_REGEX.test(value) ||
      SENSITIVE_KEYWORD_REGEX.test(value) ||
      hasConcatenatedSecretKeyword(value) ||
      LONG_OPAQUE_RUN_REGEX.test(value) ||
      hasHighEntropySecretPattern(value)
    ) {
      return {
        ok: false,
        code: 'INVALID_OBSERVATION_METADATA',
        message: `Observation ${fieldName} was rejected because it resembles sensitive or credential data.`,
      };
    }
    const textForSpanCheck = STRICT_LOWERCASE_YEAR_SUFFIX_SLUG_REGEX.test(value)
      ? value.replace(TRAILING_PLAUSIBLE_YEAR_REGEX, '')
      : value;
    const sensitiveSpans = detectSensitiveTextSpans(textForSpanCheck, { contextHint: '' });
    if (sensitiveSpans.length > 0) {
      return {
        ok: false,
        code: 'INVALID_OBSERVATION_METADATA',
        message: `Observation ${fieldName} was rejected because it resembles sensitive or credential data.`,
      };
    }
  }

  return { ok: true, value };
}

export function sanitizeIdentifierForOutput(
  value: unknown,
  fieldName: 'sessionId' | 'observationId' | 'policyVersion',
  fallback: string
): string {
  const check = validateSafeIdentifier(value, fieldName);
  return check.ok ? check.value : fallback;
}

export function validateSafeCapturedAt(
  value: unknown
): { ok: true; value: string } | { ok: false; code: GatewayFailureReasonCode; message: string } {
  if (typeof value !== 'string' || !ISO_8601_REGEX.test(value)) {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: 'Observation requires a valid ISO-8601 capturedAt timestamp.',
    };
  }
  const parsedMs = Date.parse(value);
  if (Number.isNaN(parsedMs)) {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: 'Observation requires a valid ISO-8601 capturedAt timestamp.',
    };
  }
  // Reject calendar rollover dates such as 2026-02-31T00:00:00Z
  const datePart = value.slice(0, 10);
  const [y, m, d] = datePart.split('-').map(Number);
  const checkDate = new Date(Date.UTC(y, m - 1, d));
  if (
    checkDate.getUTCFullYear() !== y ||
    checkDate.getUTCMonth() !== m - 1 ||
    checkDate.getUTCDate() !== d
  ) {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: 'Observation requires a valid ISO-8601 capturedAt timestamp.',
    };
  }
  return { ok: true, value };
}

export function sanitizeCapturedAtForOutput(value: unknown): string {
  const check = validateSafeCapturedAt(value);
  return check.ok ? check.value : '';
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

export function buildCanonicalPolicyJson(policy: PrivacyPolicyConfig): string {
  return JSON.stringify({
    protectApiKeys: policy.protectApiKeys,
    protectEmails: policy.protectEmails,
    protectFinancial: policy.protectFinancial,
    protectIpAddresses: policy.protectIpAddresses,
    protectPhones: policy.protectPhones,
    redactUncertain: policy.redactUncertain,
  });
}

export function computeCanonicalPolicyFingerprint(
  rawPolicy: unknown
): { ok: true; fingerprint: string; canonicalJson: string; policy: Readonly<PrivacyPolicyConfig> } | { ok: false; message: string } {
  const check = createCanonicalPolicySnapshot(rawPolicy);
  if (!check.ok) {
    return { ok: false, message: check.message };
  }
  return {
    ok: true,
    fingerprint: check.snapshot.fingerprint,
    canonicalJson: check.snapshot.canonicalJson,
    policy: check.snapshot.policy,
  };
}

/**
 * Independently recomputes the canonical JSON and SHA-256 fingerprint from the
 * policy object itself so adapters never trust caller-supplied fingerprint strings.
 */
export function verifyCanonicalPolicySnapshot(
  snapshot: unknown
): { ok: true; fingerprint: string; policy: Readonly<PrivacyPolicyConfig> } | { ok: false; message: string } {
  if (!isStrictPlainObject(snapshot)) {
    return { ok: false, message: 'Policy snapshot must be a plain object.' };
  }

  // Reject unexpected symbol keys on outer snapshot wrapper
  if (Object.getOwnPropertySymbols(snapshot).length > 0) {
    return { ok: false, message: 'Policy snapshot wrapper contains unsupported symbol keys.' };
  }

  // Reject unexpected own properties (enumerable or non-enumerable) on outer wrapper
  const ownNames = Object.getOwnPropertyNames(snapshot);
  for (const key of ownNames) {
    if (!SNAPSHOT_KEYS.includes(key as keyof CanonicalPolicySnapshot)) {
      return { ok: false, message: 'Policy snapshot wrapper contains an unexpected field.' };
    }
  }

  for (const key of SNAPSHOT_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(snapshot, key)) {
      return { ok: false, message: 'Policy snapshot is missing required own properties.' };
    }
  }

  const policyDesc = Object.getOwnPropertyDescriptor(snapshot, 'policy');
  const jsonDesc = Object.getOwnPropertyDescriptor(snapshot, 'canonicalJson');
  const fpDesc = Object.getOwnPropertyDescriptor(snapshot, 'fingerprint');
  if (
    !policyDesc ||
    policyDesc.get !== undefined ||
    policyDesc.set !== undefined ||
    !('value' in policyDesc) ||
    !jsonDesc ||
    jsonDesc.get !== undefined ||
    jsonDesc.set !== undefined ||
    !('value' in jsonDesc) ||
    !fpDesc ||
    fpDesc.get !== undefined ||
    fpDesc.set !== undefined ||
    !('value' in fpDesc)
  ) {
    return { ok: false, message: 'Policy snapshot cannot use accessor properties.' };
  }

  const recomputed = computeCanonicalPolicyFingerprint(policyDesc.value);
  if (!recomputed.ok) {
    return { ok: false, message: recomputed.message };
  }

  if (jsonDesc.value !== recomputed.canonicalJson || fpDesc.value !== recomputed.fingerprint) {
    return { ok: false, message: 'Policy snapshot fingerprint verification failed.' };
  }

  return {
    ok: true,
    fingerprint: recomputed.fingerprint,
    policy: recomputed.policy,
  };
}

export function createCanonicalPolicySnapshot(
  rawPolicy: unknown
): { ok: true; snapshot: CanonicalPolicySnapshot } | { ok: false; code: GatewayFailureReasonCode; message: string } {
  if (!isStrictPlainObject(rawPolicy)) {
    return {
      ok: false,
      code: 'INVALID_POLICY_SNAPSHOT',
      message: 'Privacy policy snapshot must be a plain object.',
    };
  }

  // Reject unexpected symbol keys
  if (Object.getOwnPropertySymbols(rawPolicy).length > 0) {
    return {
      ok: false,
      code: 'INVALID_POLICY_SNAPSHOT',
      message: 'Privacy policy snapshot contains unsupported symbol keys.',
    };
  }

  // Reject unexpected own properties (enumerable or non-enumerable) and accessors
  const ownNames = Object.getOwnPropertyNames(rawPolicy);
  for (const key of ownNames) {
    if (!POLICY_KEYS.includes(key as keyof PrivacyPolicyConfig)) {
      return {
        ok: false,
        code: 'INVALID_POLICY_SNAPSHOT',
        message: 'Privacy policy snapshot contains an unexpected field.',
      };
    }
    const desc = Object.getOwnPropertyDescriptor(rawPolicy, key);
    if (!desc || desc.get !== undefined || desc.set !== undefined || !('value' in desc)) {
      return {
        ok: false,
        code: 'INVALID_POLICY_SNAPSHOT',
        message: 'Privacy policy snapshot must contain plain boolean data properties.',
      };
    }
  }

  // Require all expected keys as own plain boolean data properties (no inherited props)
  const normalized: Record<string, boolean> = {};
  for (const key of POLICY_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(rawPolicy, key)) {
      return {
        ok: false,
        code: 'INVALID_POLICY_SNAPSHOT',
        message: `Privacy policy field "${key}" must be an own boolean property.`,
      };
    }
    const desc = Object.getOwnPropertyDescriptor(rawPolicy, key);
    if (!desc || desc.get !== undefined || desc.set !== undefined || !('value' in desc)) {
      return {
        ok: false,
        code: 'INVALID_POLICY_SNAPSHOT',
        message: `Privacy policy field "${key}" must be a plain boolean data property.`,
      };
    }
    if (typeof desc.value !== 'boolean') {
      return {
        ok: false,
        code: 'INVALID_POLICY_SNAPSHOT',
        message: `Privacy policy field "${key}" must be a boolean.`,
      };
    }
    normalized[key] = desc.value;
  }

  const policy = Object.freeze({
    protectEmails: normalized.protectEmails,
    protectPhones: normalized.protectPhones,
    protectFinancial: normalized.protectFinancial,
    protectApiKeys: normalized.protectApiKeys,
    protectIpAddresses: normalized.protectIpAddresses,
    redactUncertain: normalized.redactUncertain,
  });

  const canonicalJson = buildCanonicalPolicyJson(policy);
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
  | { ok: true; policySnapshot: CanonicalPolicySnapshot; sessionId: string; observationId: string; policyVersion: string }
  | { ok: false; code: GatewayFailureReasonCode; message: string } {
  if (!isStrictPlainObject(input)) {
    return {
      ok: false,
      code: 'INVALID_OBSERVATION_METADATA',
      message: 'Observation input must be a plain object.',
    };
  }

  const sessionCheck = validateSafeIdentifier(input.sessionId, 'sessionId');
  if (!sessionCheck.ok) return sessionCheck;

  const obsCheck = validateSafeIdentifier(input.observationId, 'observationId');
  if (!obsCheck.ok) return obsCheck;

  const capturedAtCheck = validateSafeCapturedAt(input.capturedAt);
  if (!capturedAtCheck.ok) return capturedAtCheck;

  const policyVerCheck = validateSafeIdentifier(input.policyVersion, 'policyVersion');
  if (!policyVerCheck.ok) return policyVerCheck;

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

  return {
    ok: true,
    policySnapshot: policyCheck.snapshot,
    sessionId: sessionCheck.value,
    observationId: obsCheck.value,
    policyVersion: policyVerCheck.value,
  };
}
