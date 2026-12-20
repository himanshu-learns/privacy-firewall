import type { DetectionCertainty, SensitiveCategory } from '../types';
import { CATEGORY_LABELS, detectSensitiveTextSpans } from '../detectors';
import { REDACTED_PLACEHOLDERS } from './types';

export interface UrlSensitiveFinding {
  start: number;
  end: number;
  category: SensitiveCategory;
  categoryLabel: string;
  certainty: DetectionCertainty;
  ruleName: string;
  validationNote: string;
  patternConfidence: number;
  tokenLength: number;
  placeholder: string;
  /**
   * Ephemeral secret strings (raw and decoded) for in-memory post-redaction
   * cross-field leak verification ONLY. Never serialized or exposed in records.
   */
  ephemeralSecrets: string[];
}

export interface UrlInspectionOutput {
  isUrlLike: boolean;
  findings: UrlSensitiveFinding[];
}

const URL_SCHEME_REGEX = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
const PROTOCOL_RELATIVE_URL_REGEX = /^\/\/(?:[^\s"'<>/@:]+(?::[^\s"'<>/@]*)?@)?[a-zA-Z0-9.-]+(?:[:/]|$|\?|#)/;
const EMBEDDED_URL_REGEX =
  /[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s"'<>]+|(?<![a-zA-Z0-9+.-:])\/\/(?:[^\s"'<>/@:]+(?::[^\s"'<>/@]*)?@)?[a-zA-Z0-9.-]+(?:\/[^\s"'<>]*|\?[^\s"'<>]*|#[^\s"'<>]*)/g;

const SENSITIVE_QUERY_OR_FRAGMENT_KEYS = new Set([
  'access_token',
  'accesstoken',
  'refresh_token',
  'refreshtoken',
  'id_token',
  'idtoken',
  'auth_token',
  'authtoken',
  'x_auth_token',
  'bearer',
  'token',
  'jwt',
  'api_key',
  'apikey',
  'x_api_key',
  'client_secret',
  'clientsecret',
  'secret',
  'private_key',
  'privatekey',
  'password',
  'passwd',
  'pwd',
  'pass',
  'auth',
  'authorization',
  'cookie',
  'set_cookie',
  'csrf',
  'csrf_token',
  'x_csrf_token',
  'xsrf',
  'xsrf_token',
  'x_xsrf_token',
  'session',
  'session_id',
  'sessionid',
  'sid',
  'sig',
  'signature',
  'x_amz_signature',
  'x_amz_security_token',
  'x_amz_credential',
  'x_goog_signature',
  'x_goog_credential',
  'otp',
  'pin',
  'cvv',
  'csc',
  'ssn',
  'email',
  'user_email',
  'phone',
  'tel',
  'mobile',
  'iban',
  'account_number',
  'acct',
  'card',
  'card_number',
  'pan',
  'routing',
]);

const AMBIGUOUS_PARAM_KEYS = new Set(['state', 'code', 'account', 'key']);

function shannonEntropy(value: string): number {
  if (!value.length) return 0;
  const freq = new Map<string, number>();
  for (const ch of value) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function countCharClasses(value: string): number {
  let classes = 0;
  if (/[a-z]/.test(value)) classes++;
  if (/[A-Z]/.test(value)) classes++;
  if (/\d/.test(value)) classes++;
  if (/[^a-zA-Z0-9]/.test(value)) classes++;
  return classes;
}

function normalizeParamKey(key: string): string {
  return decodeBounded(key).trim().toLowerCase().replace(/[-\s.]+/g, '_');
}

function classifyParamKey(
  rawKey: string,
  decodedVal: string
): { category: SensitiveCategory; certainty: DetectionCertainty; ruleName: string; note: string } | null {
  const norm = normalizeParamKey(rawKey);

  // Conservative handling for ambiguous generic keys (state, code, account, key)
  if (AMBIGUOUS_PARAM_KEYS.has(norm)) {
    const trimmedVal = decodedVal.trim();
    if (!trimmedVal) return null;
    const entropy = shannonEntropy(trimmedVal);
    const classes = countCharClasses(trimmedVal);

    if (norm === 'account') {
      if (/^\d{8,17}$/.test(trimmedVal)) {
        return {
          category: 'bank_account',
          certainty: 'confirmed',
          ruleName: 'URL Financial Account Parameter',
          note: 'Numeric account identifier in URL account parameter',
        };
      }
      if (trimmedVal.length >= 12 && entropy >= 3.2 && classes >= 2) {
        return {
          category: 'bank_account',
          certainty: 'uncertain',
          ruleName: 'URL Ambiguous Account Identifier',
          note: 'High-entropy value in URL account parameter',
        };
      }
      return null;
    }

    if (norm === 'code') {
      if (/^\d{4,8}$/.test(trimmedVal)) {
        return {
          category: 'api_key',
          certainty: 'confirmed',
          ruleName: 'URL One-Time Code Parameter',
          note: 'Numeric code format in URL code parameter',
        };
      }
      if (trimmedVal.length >= 12 && entropy >= 3.2 && classes >= 2) {
        return {
          category: 'api_key',
          certainty: 'confirmed',
          ruleName: 'URL Auth Code Parameter',
          note: 'High-entropy authorization code in URL code parameter',
        };
      }
      return null;
    }

    if (norm === 'state') {
      if (trimmedVal.length >= 16 && entropy >= 3.4 && classes >= 2) {
        return {
          category: 'api_key',
          certainty: 'uncertain',
          ruleName: 'URL High-Entropy State Parameter',
          note: 'High-entropy token-like value in URL state parameter',
        };
      }
      return null;
    }

    if (norm === 'key') {
      if (trimmedVal.length >= 12 && entropy >= 3.0 && classes >= 2) {
        return {
          category: 'api_key',
          certainty: 'confirmed',
          ruleName: 'URL API Key Parameter',
          note: 'High-entropy value in URL key parameter',
        };
      }
      return null;
    }
  }

  if (!SENSITIVE_QUERY_OR_FRAGMENT_KEYS.has(norm)) {
    // Prefix/suffix heuristic for provider-specific secret keys
    if (/(?:_token|_secret|_password|_api_key|_apikey|_signature|_credential|_csrf|_xsrf|_cookie)$/.test(norm)) {
      return {
        category: 'api_key',
        certainty: 'confirmed',
        ruleName: 'URL Sensitive Parameter Key',
        note: 'Matched sensitive credential query/fragment parameter name',
      };
    }
    return null;
  }

  if (norm === 'email' || norm === 'user_email') {
    return {
      category: 'email',
      certainty: 'confirmed',
      ruleName: 'URL Email Parameter',
      note: 'Matched email parameter in URL query/fragment',
    };
  }
  if (norm === 'phone' || norm === 'tel' || norm === 'mobile') {
    return {
      category: 'phone',
      certainty: 'confirmed',
      ruleName: 'URL Phone Parameter',
      note: 'Matched phone parameter in URL query/fragment',
    };
  }
  if (norm === 'card' || norm === 'card_number' || norm === 'pan' || norm === 'cvv' || norm === 'csc') {
    return {
      category: 'payment_card',
      certainty: 'confirmed',
      ruleName: 'URL Payment Parameter',
      note: 'Matched payment card parameter in URL query/fragment',
    };
  }
  if (norm === 'iban' || norm === 'account_number' || norm === 'acct' || norm === 'routing' || norm === 'ssn') {
    return {
      category: 'bank_account',
      certainty: 'confirmed',
      ruleName: 'URL Financial Account Parameter',
      note: 'Matched financial identifier parameter in URL query/fragment',
    };
  }
  return {
    category: 'api_key',
    certainty: 'confirmed',
    ruleName: 'URL Credential / Token Parameter',
    note: 'Matched sensitive token/secret/cookie/CSRF parameter in URL query/fragment',
  };
}

/**
 * Safely decodes percent-encoded strings up to `maxPasses` iterations so
 * single- and double-encoded secrets are detected without throwing on bad `%` escapes.
 */
export function decodeBounded(input: string, maxPasses = 3): string {
  let current = input;
  for (let i = 0; i < maxPasses; i++) {
    if (!current.includes('%') && !current.includes('+')) break;
    let next: string;
    try {
      next = decodeURIComponent(current.replace(/\+/g, '%20'));
    } catch {
      // Fallback: decode valid individual %XX triplets only
      next = current.replace(/%([0-9A-Fa-f]{2})/g, (_, hex: string) => {
        try {
          return decodeURIComponent(`%${hex}`);
        } catch {
          return `%${hex}`;
        }
      });
    }
    if (next === current) break;
    current = next;
  }
  return current;
}

export function looksLikeUrl(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed) return false;
  if (URL_SCHEME_REGEX.test(trimmed)) return true;
  if (PROTOCOL_RELATIVE_URL_REGEX.test(trimmed)) return true;
  if (/^[^\s/]+\/[^\s]*[?#][^\s]+/.test(trimmed)) return true;
  if (/^[?#][a-zA-Z0-9_-]+=/.test(trimmed)) return true;
  return false;
}

function isAlreadyPlaceholder(val: string): boolean {
  return /^\[REDACTED:[A-Z_]+\]$/.test(val.trim());
}

function collectDecodedSecrets(rawVal: string): string[] {
  const set = new Set<string>();
  const trimmed = rawVal.trim();
  if (trimmed.length >= 4 && !isAlreadyPlaceholder(trimmed)) {
    set.add(trimmed);
  }
  const decoded = decodeBounded(trimmed).trim();
  if (decoded.length >= 4 && decoded !== trimmed && !isAlreadyPlaceholder(decoded)) {
    set.add(decoded);
  }
  return Array.from(set);
}

function inspectKeyValueSegment(
  fullText: string,
  segStart: number,
  segEnd: number,
  isFragment: boolean,
  findings: UrlSensitiveFinding[]
): void {
  const segment = fullText.slice(segStart, segEnd);
  if (!segment) return;

  let cursor = 0;
  const parts = segment.split('&');
  for (const part of parts) {
    const partStart = segStart + cursor;
    const partEnd = partStart + part.length;
    cursor += part.length + 1;

    if (!part) continue;
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) {
      // Bare fragment/query value: scan decoded text for embedded sensitive patterns
      const decoded = decodeBounded(part);
      if (isAlreadyPlaceholder(part) || isAlreadyPlaceholder(decoded)) continue;
      const spans = detectSensitiveTextSpans(decoded);
      if (spans.length > 0) {
        const top = spans[0];
        findings.push({
          start: partStart,
          end: partEnd,
          category: top.category,
          categoryLabel: top.categoryLabel,
          certainty: top.certainty,
          ruleName: isFragment ? 'URL Sensitive Fragment Value' : 'URL Query Embedded Sensitive Data',
          validationNote:
            decoded !== part
              ? 'Sensitive pattern detected in percent-encoded URL component'
              : 'Sensitive pattern detected in URL component',
          patternConfidence: top.patternConfidence,
          tokenLength: part.length,
          placeholder: isFragment ? REDACTED_PLACEHOLDERS.url_fragment : REDACTED_PLACEHOLDERS.url_param,
          ephemeralSecrets: collectDecodedSecrets(part),
        });
      }
      continue;
    }

    const rawKey = part.slice(0, eqIdx);
    const rawVal = part.slice(eqIdx + 1);
    const valStart = partStart + eqIdx + 1;
    const valEnd = partEnd;

    if (!rawVal || isAlreadyPlaceholder(rawVal)) continue;
    const decodedVal = decodeBounded(rawVal);
    if (isAlreadyPlaceholder(decodedVal)) continue;

    // 1. Check parameter key name (e.g., access_token, refresh_token, api_key, cookie, csrf)
    const keyInfo = classifyParamKey(rawKey, decodedVal);
    if (keyInfo) {
      findings.push({
        start: valStart,
        end: valEnd,
        category: keyInfo.category,
        categoryLabel: CATEGORY_LABELS[keyInfo.category],
        certainty: keyInfo.certainty,
        ruleName: isFragment ? `${keyInfo.ruleName} (Fragment)` : keyInfo.ruleName,
        validationNote:
          decodedVal !== rawVal
            ? `${keyInfo.note} (percent-encoded value)`
            : keyInfo.note,
        patternConfidence: keyInfo.certainty === 'confirmed' ? 96 : 62,
        tokenLength: rawVal.length,
        placeholder: isFragment ? REDACTED_PLACEHOLDERS.url_fragment : REDACTED_PLACEHOLDERS.url_param,
        ephemeralSecrets: collectDecodedSecrets(rawVal),
      });
      continue;
    }

    // 2. Even for non-sensitive parameter names, inspect decoded value for embedded PII/secrets/nested URLs
    const valueSpans = detectSensitiveTextSpans(decodedVal);
    if (valueSpans.length > 0) {
      const top = valueSpans[0];
      findings.push({
        start: valStart,
        end: valEnd,
        category: top.category,
        categoryLabel: top.categoryLabel,
        certainty: top.certainty,
        ruleName:
          decodedVal !== rawVal
            ? 'Percent-Encoded Sensitive URL Value'
            : isFragment
              ? 'URL Fragment Embedded Sensitive Value'
              : 'URL Query Embedded Sensitive Value',
        validationNote:
          decodedVal !== rawVal
            ? `${top.ruleName} matched after percent-decoding`
            : `${top.ruleName} matched inside URL value`,
        patternConfidence: top.patternConfidence,
        tokenLength: rawVal.length,
        placeholder: isFragment ? REDACTED_PLACEHOLDERS.url_fragment : REDACTED_PLACEHOLDERS.url_param,
        ephemeralSecrets: collectDecodedSecrets(rawVal),
      });
      continue;
    }

    // 3. Check for nested URL inside parameter value (e.g. ?redirect=https://user:pass@example.com)
    if (looksLikeUrl(decodedVal) && decodedVal !== fullText.slice(valStart, valEnd)) {
      const nested = inspectSingleUrl(decodedVal, 0, decodedVal.length);
      if (nested.length > 0) {
        const top = nested[0];
        findings.push({
          start: valStart,
          end: valEnd,
          category: top.category,
          categoryLabel: top.categoryLabel,
          certainty: top.certainty,
          ruleName: 'Nested URL Sensitive Content',
          validationNote: 'Sensitive credential/data detected inside nested encoded URL',
          patternConfidence: top.patternConfidence,
          tokenLength: rawVal.length,
          placeholder: isFragment ? REDACTED_PLACEHOLDERS.url_fragment : REDACTED_PLACEHOLDERS.url_param,
          ephemeralSecrets: [
            ...collectDecodedSecrets(rawVal),
            ...nested.flatMap((n) => n.ephemeralSecrets),
          ],
        });
      }
    }
  }
}

function inspectSingleUrl(fullText: string, urlStart: number, urlEnd: number): UrlSensitiveFinding[] {
  const findings: UrlSensitiveFinding[] = [];
  const urlStr = fullText.slice(urlStart, urlEnd);

  // Locate scheme:// or protocol-relative //
  const schemeMatch = URL_SCHEME_REGEX.exec(urlStr);
  const isProtoRelative = !schemeMatch && urlStr.startsWith('//');
  const hasAuthority = Boolean(schemeMatch) || isProtoRelative;
  const authorityStart = schemeMatch ? schemeMatch[0].length : isProtoRelative ? 2 : 0;

  const hashIdx = urlStr.indexOf('#');
  const beforeHash = hashIdx === -1 ? urlStr : urlStr.slice(0, hashIdx);
  const queryIdx = beforeHash.indexOf('?');

  // 1. User-info section (scheme://user:password@host or //user:password@host)
  if (hasAuthority) {
    const restAfterScheme = beforeHash.slice(authorityStart);
    const slashIdx = restAfterScheme.search(/[/?#]/);
    const authority = slashIdx === -1 ? restAfterScheme : restAfterScheme.slice(0, slashIdx);
    const atIdx = authority.lastIndexOf('@');
    if (atIdx !== -1) {
      const userInfoStart = urlStart + authorityStart;
      const userInfoEnd = userInfoStart + atIdx;
      const rawUserInfo = authority.slice(0, atIdx);
      if (rawUserInfo && !isAlreadyPlaceholder(rawUserInfo)) {
        const secrets = collectDecodedSecrets(rawUserInfo);
        const colonIdx = rawUserInfo.indexOf(':');
        if (colonIdx !== -1) {
          const passPart = rawUserInfo.slice(colonIdx + 1);
          secrets.push(...collectDecodedSecrets(passPart));
        }
        findings.push({
          start: userInfoStart,
          end: userInfoEnd,
          category: 'api_key',
          categoryLabel: CATEGORY_LABELS.api_key,
          certainty: 'confirmed',
          ruleName: 'URL User-Info Credentials',
          validationNote: 'Credentials detected in URL authority user-info section',
          patternConfidence: 98,
          tokenLength: rawUserInfo.length,
          placeholder: REDACTED_PLACEHOLDERS.url_credential,
          ephemeralSecrets: Array.from(new Set(secrets)),
        });
      }
    }
  }

  // 2. Host + Path segment scan (emails, IPs, JWTs, API keys, percent-encoded values)
  const pathEndRel = queryIdx === -1 ? beforeHash.length : queryIdx;
  const hostPathStartRel = (() => {
    if (!hasAuthority) return 0;
    const rest = beforeHash.slice(authorityStart, pathEndRel);
    const atIdx = rest.lastIndexOf('@');
    return atIdx === -1 ? authorityStart : authorityStart + atIdx + 1;
  })();

  const hostPathRaw = beforeHash.slice(hostPathStartRel, pathEndRel);
  const hostPathOffset = urlStart + hostPathStartRel;
  if (hostPathRaw) {
    // Check raw host/path directly for exact offsets
    const rawSpans = detectSensitiveTextSpans(hostPathRaw);
    for (const sp of rawSpans) {
      const rawMatch = hostPathRaw.slice(sp.start, sp.end);
      if (isAlreadyPlaceholder(rawMatch)) continue;
      findings.push({
        start: hostPathOffset + sp.start,
        end: hostPathOffset + sp.end,
        category: sp.category,
        categoryLabel: sp.categoryLabel,
        certainty: sp.certainty,
        ruleName: `URL Path/Host ${sp.ruleName}`,
        validationNote: sp.validationNote,
        patternConfidence: sp.patternConfidence,
        tokenLength: sp.tokenLength,
        placeholder:
          sp.certainty === 'uncertain' && sp.category === 'bank_account'
            ? REDACTED_PLACEHOLDERS.uncertain
            : REDACTED_PLACEHOLDERS[sp.category],
        ephemeralSecrets: collectDecodedSecrets(rawMatch),
      });
    }

    // Check percent-encoded path segments individually so encoded secrets cannot slip past
    if (hostPathRaw.includes('%')) {
      let segCursor = 0;
      const segments = hostPathRaw.split('/');
      for (const seg of segments) {
        const segStart = hostPathOffset + segCursor;
        const segEnd = segStart + seg.length;
        segCursor += seg.length + 1;
        if (!seg || !seg.includes('%')) continue;
        const decodedSeg = decodeBounded(seg);
        if (decodedSeg === seg || isAlreadyPlaceholder(decodedSeg)) continue;
        const decSpans = detectSensitiveTextSpans(decodedSeg);
        if (decSpans.length > 0) {
          const top = decSpans[0];
          const alreadyCovered = findings.some(
            (f) => f.start <= segStart && f.end >= segEnd
          );
          if (!alreadyCovered) {
            findings.push({
              start: segStart,
              end: segEnd,
              category: top.category,
              categoryLabel: top.categoryLabel,
              certainty: top.certainty,
              ruleName: 'Percent-Encoded URL Path Segment',
              validationNote: `${top.ruleName} matched after percent-decoding URL path`,
              patternConfidence: top.patternConfidence,
              tokenLength: seg.length,
              placeholder: REDACTED_PLACEHOLDERS[top.category],
              ephemeralSecrets: collectDecodedSecrets(seg),
            });
          }
        }
      }
    }
  }

  // 3. Query string parameters (?a=1&b=2)
  if (queryIdx !== -1) {
    const qStart = urlStart + queryIdx + 1;
    const qEnd = urlStart + beforeHash.length;
    inspectKeyValueSegment(fullText, qStart, qEnd, false, findings);
  }

  // 4. URL fragment (#access_token=... or #user@example.com)
  if (hashIdx !== -1) {
    const fStart = urlStart + hashIdx + 1;
    const fEnd = urlEnd;
    inspectKeyValueSegment(fullText, fStart, fEnd, true, findings);
  }

  return findings;
}

/**
 * Inspects a URL field (or free-text field containing embedded URLs) for
 * credentials in user-info, sensitive query/fragment parameters, API keys,
 * emails, IPs, and percent-encoded sensitive values.
 */
export function inspectUrlSensitiveSpans(
  text: string,
  treatWholeFieldAsUrl = false
): UrlInspectionOutput {
  if (!text) return { isUrlLike: false, findings: [] };

  const findings: UrlSensitiveFinding[] = [];
  let isUrlLike = false;

  if (treatWholeFieldAsUrl && looksLikeUrl(text)) {
    isUrlLike = true;
    const trimmedStart = text.search(/\S/);
    const trimmedEnd = text.trimEnd().length;
    if (trimmedStart >= 0 && trimmedEnd > trimmedStart) {
      findings.push(...inspectSingleUrl(text, trimmedStart, trimmedEnd));
    }
  } else {
    let m: RegExpExecArray | null;
    EMBEDDED_URL_REGEX.lastIndex = 0;
    while ((m = EMBEDDED_URL_REGEX.exec(text)) !== null) {
      isUrlLike = true;
      findings.push(...inspectSingleUrl(text, m.index, m.index + m[0].length));
    }
  }

  // Deduplicate overlapping findings (keep highest confidence / longest span)
  findings.sort((a, b) => {
    if (a.certainty !== b.certainty) return a.certainty === 'confirmed' ? -1 : 1;
    if (b.patternConfidence !== a.patternConfidence) return b.patternConfidence - a.patternConfidence;
    return b.end - b.start - (a.end - a.start);
  });

  const accepted: UrlSensitiveFinding[] = [];
  for (const cand of findings) {
    const overlaps = accepted.some((e) => cand.start < e.end && cand.end > e.start);
    if (!overlaps) {
      accepted.push(cand);
    }
  }
  accepted.sort((a, b) => a.start - b.start);

  return { isUrlLike, findings: accepted };
}

/**
 * Checks whether any string still holds percent-encoded sensitive text
 * after redaction placeholders are stripped. Used during post-redaction verification.
 */
export function hasPercentEncodedSensitiveContent(text: string): boolean {
  if (!text || !text.includes('%')) return false;
  const decoded = decodeBounded(text);
  if (decoded === text) return false;
  return detectSensitiveTextSpans(decoded).length > 0;
}
