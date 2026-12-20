import type {
  BoundingBox,
  DetectionCertainty,
  OcrLineBox,
  OcrWordBox,
  RawDetectionCandidate,
  SensitiveCategory,
} from './types';

interface WordCharSpan {
  word: OcrWordBox;
  start: number;
  end: number;
}

export interface TextDetectionSpan {
  category: SensitiveCategory;
  categoryLabel: string;
  certainty: DetectionCertainty;
  ruleName: string;
  validationNote: string;
  patternConfidence: number;
  priority: number;
  start: number;
  end: number;
  tokenLength: number;
}

type InternalCandidate = TextDetectionSpan;

export const CATEGORY_LABELS: Record<SensitiveCategory, string> = {
  email: 'Email Address',
  phone: 'Phone Number',
  payment_card: 'Payment Card',
  bank_account: 'Bank Account',
  api_key: 'API Key / Token',
  ip_address: 'IP Address',
};

function passesLuhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    const code = digits.charCodeAt(i) - 48;
    if (code < 0 || code > 9) return false;
    let d = code;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function passesIbanMod97(raw: string): boolean {
  const clean = raw.replace(/[\s-]/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const ch = rearranged.charCodeAt(i);
    const expanded = ch >= 65 && ch <= 90 ? String(ch - 55) : rearranged[i];
    for (let j = 0; j < expanded.length; j++) {
      remainder = (remainder * 10 + Number(expanded[j])) % 97;
    }
  }
  return remainder === 1;
}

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

function isValidIpv4(candidate: string): boolean {
  const parts = candidate.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (part.length === 0 || part.length > 3) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

function isLikelyDateOrTime(raw: string): boolean {
  const trimmed = raw.trim();
  if (/^\d{4}[-/]\d{1,2}[-/]\d{1,2}$/.test(trimmed)) return true;
  if (/^\d{1,2}[-/]\d{1,2}[-/]\d{2,4}$/.test(trimmed)) return true;
  return false;
}

const NEGATIVE_BANKING_CONTEXT_REGEX =
  /\b(?:non[\s-]?bank(?:ing)?(?:\s+(?:account|acct|reference|identifier|number|id))?|not\s+a\s+bank(?:ing)?(?:\s+(?:account|acct|reference|identifier|number|id))?)\b/gi;

const POSITIVE_BANKING_CONTEXT_REGEX =
  /\b(?:account|acct|routing|aba|iban|swift|bic|bank|checking|savings|wire|beneficiary|sort\s*code)\b/;

export function hasConfirmedBankingContext(lineLower: string): boolean {
  const withoutNegativePhrases = lineLower.replace(NEGATIVE_BANKING_CONTEXT_REGEX, ' ');
  return POSITIVE_BANKING_CONTEXT_REGEX.test(withoutNegativePhrases);
}

export function isValidBoundingBox(
  box: BoundingBox | null | undefined,
  imageWidth: number,
  imageHeight: number
): boolean {
  if (!box) return false;
  if (!Number.isFinite(imageWidth) || !Number.isFinite(imageHeight)) return false;
  if (imageWidth <= 0 || imageHeight <= 0) return false;
  const { x0, y0, x1, y1 } = box;
  if (
    !Number.isFinite(x0) ||
    !Number.isFinite(y0) ||
    !Number.isFinite(x1) ||
    !Number.isFinite(y1)
  ) {
    return false;
  }
  if (x1 <= x0 || y1 <= y0) return false;
  const clampedX0 = Math.max(0, Math.floor(x0));
  const clampedY0 = Math.max(0, Math.floor(y0));
  const clampedX1 = Math.min(imageWidth, Math.ceil(x1));
  const clampedY1 = Math.min(imageHeight, Math.ceil(y1));
  if (clampedX1 - clampedX0 < 2 || clampedY1 - clampedY0 < 2) return false;
  return true;
}

function mergeBoundingBoxes(boxes: BoundingBox[]): BoundingBox {
  let x0 = Infinity;
  let y0 = Infinity;
  let x1 = -Infinity;
  let y1 = -Infinity;
  for (const box of boxes) {
    if (box.x0 < x0) x0 = box.x0;
    if (box.y0 < y0) y0 = box.y0;
    if (box.x1 > x1) x1 = box.x1;
    if (box.y1 > y1) y1 = box.y1;
  }
  return { x0, y0, x1, y1 };
}

function computeSpanBoundingBox(
  spans: WordCharSpan[],
  matchStart: number,
  matchEnd: number,
  imageWidth: number,
  imageHeight: number
): {
  bbox: BoundingBox;
  ocrConfidence: number;
  hasReliableBoundingBox: boolean;
  unreliableReason?: string;
} {
  const intersecting = spans.filter((s) => s.end > matchStart && s.start < matchEnd);
  if (intersecting.length === 0) {
    return {
      bbox: { x0: 0, y0: 0, x1: 0, y1: 0 },
      ocrConfidence: 0,
      hasReliableBoundingBox: false,
      unreliableReason: 'No OCR word span matched the detected character offsets.',
    };
  }

  const boxes: BoundingBox[] = [];
  let confSum = 0;
  let missingValidBox = false;

  for (const span of intersecting) {
    confSum += Number.isFinite(span.word.confidence) ? span.word.confidence : 0;
    const localStart = Math.max(0, matchStart - span.start);
    const localEnd = Math.min(span.word.text.length, matchEnd - span.start);

    // Use exact OCR symbol boxes only when every sliced symbol box is valid
    if (
      span.word.symbols &&
      span.word.symbols.length === span.word.text.length &&
      localEnd > localStart &&
      (localStart > 0 || localEnd < span.word.text.length)
    ) {
      const slicedSymbols = span.word.symbols.slice(localStart, localEnd);
      const allSymbolsValid =
        slicedSymbols.length > 0 &&
        slicedSymbols.every((sym) => isValidBoundingBox(sym.bbox, imageWidth, imageHeight));
      if (allSymbolsValid) {
        boxes.push(mergeBoundingBoxes(slicedSymbols.map((sym) => sym.bbox)));
        continue;
      }
    }

    if (isValidBoundingBox(span.word.bbox, imageWidth, imageHeight)) {
      boxes.push(span.word.bbox);
    } else {
      missingValidBox = true;
    }
  }

  const ocrConfidence = Math.round(confSum / intersecting.length);
  if (missingValidBox || boxes.length === 0) {
    return {
      bbox: { x0: 0, y0: 0, x1: 0, y1: 0 },
      ocrConfidence,
      hasReliableBoundingBox: false,
      unreliableReason: 'OCR bounding box was missing, zero-area, or outside image bounds.',
    };
  }

  const merged = mergeBoundingBoxes(boxes);
  const padX = 3;
  const padY = 2;
  const padded: BoundingBox = {
    x0: Math.max(0, Math.floor(merged.x0 - padX)),
    y0: Math.max(0, Math.floor(merged.y0 - padY)),
    x1: Math.min(imageWidth, Math.ceil(merged.x1 + padX)),
    y1: Math.min(imageHeight, Math.ceil(merged.y1 + padY)),
  };

  if (!isValidBoundingBox(padded, imageWidth, imageHeight)) {
    return {
      bbox: { x0: 0, y0: 0, x1: 0, y1: 0 },
      ocrConfidence,
      hasReliableBoundingBox: false,
      unreliableReason: 'Computed redaction box collapsed after clamping to image bounds.',
    };
  }

  return {
    bbox: padded,
    ocrConfidence,
    hasReliableBoundingBox: true,
  };
}

function spanOverlapRatio(aStart: number, aEnd: number, bStart: number, bEnd: number): number {
  const overlap = Math.max(0, Math.min(aEnd, bEnd) - Math.max(aStart, bStart));
  const minLen = Math.max(1, Math.min(aEnd - aStart, bEnd - bStart));
  return overlap / minLen;
}

function detectInLine(
  lineText: string,
  lineLower: string
): InternalCandidate[] {
  const candidates: InternalCandidate[] = [];

  // 1. API Keys & Credential Tokens (Priority 100)
  const knownApiPatterns: Array<{ regex: RegExp; rule: string; note: string; conf: number }> = [
    {
      regex: /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{14,}\b/g,
      rule: 'Provider Secret Key Prefix',
      note: 'Matched live/test secret key prefix format',
      conf: 97,
    },
    {
      regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
      rule: 'OpenAI-Style Secret Key',
      note: 'Matched sk- token signature and minimum length',
      conf: 95,
    },
    {
      regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
      rule: 'GitHub Personal Access Token',
      note: 'Matched GitHub PAT prefix and length',
      conf: 97,
    },
    {
      regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
      rule: 'GitHub Fine-Grained Token',
      note: 'Matched fine-grained token prefix',
      conf: 97,
    },
    {
      regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
      rule: 'AWS Access Key ID',
      note: 'Matched 20-char IAM access key prefix',
      conf: 96,
    },
    {
      regex: /\bAIza[0-9A-Za-z_-]{30,}\b/g,
      rule: 'Google Cloud API Key',
      note: 'Matched AIza key prefix and length',
      conf: 97,
    },
    {
      regex: /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/g,
      rule: 'Slack Workspace Token',
      note: 'Matched Slack xox token signature',
      conf: 95,
    },
    {
      regex: /\bglpat-[A-Za-z0-9_-]{18,}\b/g,
      rule: 'GitLab Personal Access Token',
      note: 'Matched glpat- prefix signature',
      conf: 96,
    },
    {
      regex: /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g,
      rule: 'JSON Web Token (JWT)',
      note: 'Matched 3-segment Base64URL JWT structure',
      conf: 95,
    },
    {
      regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/gi,
      rule: 'Bearer Authorization Header',
      note: 'Matched Bearer scheme with credential token',
      conf: 93,
    },
  ];

  for (const pat of knownApiPatterns) {
    let m: RegExpExecArray | null;
    while ((m = pat.regex.exec(lineText)) !== null) {
      candidates.push({
        category: 'api_key',
        categoryLabel: CATEGORY_LABELS.api_key,
        certainty: 'confirmed',
        ruleName: pat.rule,
        validationNote: pat.note,
        patternConfidence: pat.conf,
        priority: 100,
        start: m.index,
        end: m.index + m[0].length,
        tokenLength: m[0].length,
      });
    }
  }

  // Key-value secret assignment on line (e.g. api_key = "..." or Token: ...)
  const kvSecretRegex =
    /\b(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|token|secret|password)\b\s*[:=]\s*['"]?([A-Za-z0-9._~+/=-]{12,})['"]?/gi;
  let kvMatch: RegExpExecArray | null;
  while ((kvMatch = kvSecretRegex.exec(lineText)) !== null) {
    const val = kvMatch[1];
    const entropy = shannonEntropy(val);
    const classes = countCharClasses(val);
    if (entropy >= 2.8 && classes >= 2) {
      const valStart = kvMatch.index + kvMatch[0].indexOf(val);
      candidates.push({
        category: 'api_key',
        categoryLabel: CATEGORY_LABELS.api_key,
        certainty: 'confirmed',
        ruleName: 'Credential Key-Value Assignment',
        validationNote: `Credential label + high-entropy value (${entropy.toFixed(1)} bits)`,
        patternConfidence: 90,
        priority: 98,
        start: valStart,
        end: valStart + val.length,
        tokenLength: val.length,
      });
    }
  }

  // Standalone high-entropy token (uncertain)
  const highEntropyRegex = /\b[A-Za-z0-9_-]{24,}\b/g;
  let heMatch: RegExpExecArray | null;
  while ((heMatch = highEntropyRegex.exec(lineText)) !== null) {
    const token = heMatch[0];
    const entropy = shannonEntropy(token);
    const classes = countCharClasses(token);
    if (entropy >= 3.6 && classes >= 3 && !/^\d+$/.test(token)) {
      candidates.push({
        category: 'api_key',
        categoryLabel: CATEGORY_LABELS.api_key,
        certainty: 'uncertain',
        ruleName: 'Unlabeled High-Entropy String',
        validationNote: `High Shannon entropy (${entropy.toFixed(1)} bits) without key label`,
        patternConfidence: 58,
        priority: 40,
        start: heMatch.index,
        end: heMatch.index + token.length,
        tokenLength: token.length,
      });
    }
  }

  // 2. Email Addresses (Priority 95)
  const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,12}\b/g;
  let emailMatch: RegExpExecArray | null;
  while ((emailMatch = emailRegex.exec(lineText)) !== null) {
    const val = emailMatch[0];
    const [, domain] = val.split('@');
    if (domain && !domain.includes('..') && !domain.startsWith('-') && !domain.endsWith('-')) {
      candidates.push({
        category: 'email',
        categoryLabel: CATEGORY_LABELS.email,
        certainty: 'confirmed',
        ruleName: 'RFC-Style Email Syntax',
        validationNote: 'Valid local-part, domain separator, and TLD check',
        patternConfidence: 96,
        priority: 95,
        start: emailMatch.index,
        end: emailMatch.index + val.length,
        tokenLength: val.length,
      });
    }
  }

  // 3. Payment Cards (Priority 92)
  const cardRegex = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g;
  let cardMatch: RegExpExecArray | null;
  while ((cardMatch = cardRegex.exec(lineText)) !== null) {
    const raw = cardMatch[0].trim();
    const digits = raw.replace(/[ -]/g, '');
    if (digits.length < 13 || digits.length > 19) continue;
    if (isLikelyDateOrTime(raw)) continue;

    const hasCardGrouping = /^\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,4})?$/.test(raw);
    const hasCardContext = /\b(?:card|visa|mastercard|amex|discover|debit|credit|pan|billing)\b/.test(
      lineLower
    );
    const luhnOk = passesLuhn(digits);
    const knownBin = /^(?:4|5[1-5]|2[2-7]|3[47]|6011|65)/.test(digits);

    if (luhnOk && (hasCardGrouping || hasCardContext || (knownBin && digits.length >= 15))) {
      candidates.push({
        category: 'payment_card',
        categoryLabel: CATEGORY_LABELS.payment_card,
        certainty: 'confirmed',
        ruleName: 'Payment Card Luhn Checksum',
        validationNote: `Passed Luhn mod-10 validation (${digits.length} digits)`,
        patternConfidence: 96,
        priority: 92,
        start: cardMatch.index,
        end: cardMatch.index + cardMatch[0].length,
        tokenLength: digits.length,
      });
    } else if (hasCardGrouping || hasCardContext) {
      candidates.push({
        category: 'payment_card',
        categoryLabel: CATEGORY_LABELS.payment_card,
        certainty: 'uncertain',
        ruleName: 'Card-Formatted Numeric Sequence',
        validationNote: luhnOk
          ? 'Passed Luhn check without card label'
          : 'Card spacing/context detected; Luhn checksum unverified',
        patternConfidence: 63,
        priority: 55,
        start: cardMatch.index,
        end: cardMatch.index + cardMatch[0].length,
        tokenLength: digits.length,
      });
    }
  }

  // 4. IP Addresses (Priority 90)
  const ipv4Regex = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g;
  let ipMatch: RegExpExecArray | null;
  while ((ipMatch = ipv4Regex.exec(lineText)) !== null) {
    const raw = ipMatch[0];
    if (!isValidIpv4(raw)) continue;
    const prevChar = ipMatch.index > 0 ? lineText[ipMatch.index - 1] : '';
    const nearVersion =
      prevChar === 'v' ||
      prevChar === 'V' ||
      /\b(?:version|release|build|sdk|patch)\b/.test(lineLower);

    candidates.push({
      category: 'ip_address',
      categoryLabel: CATEGORY_LABELS.ip_address,
      certainty: nearVersion ? 'uncertain' : 'confirmed',
      ruleName: nearVersion ? 'Dotted Quad Near Version String' : 'IPv4 Address Validation',
      validationNote: nearVersion
        ? 'Valid 0-255 octets, but adjacent to version/build context'
        : 'Validated 4 octets within 0–255 IPv4 bounds',
      patternConfidence: nearVersion ? 56 : 93,
      priority: nearVersion ? 45 : 90,
      start: ipMatch.index,
      end: ipMatch.index + raw.length,
      tokenLength: raw.length,
    });
  }

  const ipv6Regex = /\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b/g;
  let ipv6Match: RegExpExecArray | null;
  while ((ipv6Match = ipv6Regex.exec(lineText)) !== null) {
    candidates.push({
      category: 'ip_address',
      categoryLabel: CATEGORY_LABELS.ip_address,
      certainty: 'confirmed',
      ruleName: 'IPv6 Hexadecimal Structure',
      validationNote: 'Matched multi-segment IPv6 address format',
      patternConfidence: 90,
      priority: 90,
      start: ipv6Match.index,
      end: ipv6Match.index + ipv6Match[0].length,
      tokenLength: ipv6Match[0].length,
    });
  }

  // 5. Phone Numbers (Priority 86)
  const phoneRegex =
    /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\b\d{3})[\s.-]\d{3,4}[\s.-]\d{4}\b|\+\d{1,3}[\s.-]?\d{6,12}\b/g;
  let phoneMatch: RegExpExecArray | null;
  while ((phoneMatch = phoneRegex.exec(lineText)) !== null) {
    const raw = phoneMatch[0].trim();
    if (isLikelyDateOrTime(raw)) continue;
    if (/^\d+\.\d+\.\d+\.\d+$/.test(raw)) continue;

    const digits = raw.replace(/\D/g, '');
    if (digits.length < 10 || digits.length > 15) continue;

    const hasIntlOrParens = raw.startsWith('+') || /\(\d{2,4}\)/.test(raw);
    const hasPhoneContext = /\b(?:phone|tel|telephone|mobile|cell|fax|call|contact)\b/.test(
      lineLower
    );

    candidates.push({
      category: 'phone',
      categoryLabel: CATEGORY_LABELS.phone,
      certainty: hasIntlOrParens || hasPhoneContext || digits.length === 10 ? 'confirmed' : 'uncertain',
      ruleName: hasIntlOrParens
        ? 'International / Area-Code Phone Format'
        : 'Structured Telephone Pattern',
      validationNote:
        hasIntlOrParens || hasPhoneContext
          ? `Phone structure verified (${digits.length} digits)`
          : `Standard 10-digit separator format (${digits.length} digits)`,
      patternConfidence: hasIntlOrParens || hasPhoneContext ? 93 : 84,
      priority: 86,
      start: phoneMatch.index,
      end: phoneMatch.index + phoneMatch[0].length,
      tokenLength: digits.length,
    });
  }

  // 6. Bank Account-Like Numbers & IBANs (Priority 84 confirmed, 35 uncertain)
  const ibanRegex = /\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{2,4}){2,8}\b/g;
  let ibanMatch: RegExpExecArray | null;
  while ((ibanMatch = ibanRegex.exec(lineText)) !== null) {
    const raw = ibanMatch[0];
    const cleanLen = raw.replace(/[\s-]/g, '').length;
    if (cleanLen < 15 || cleanLen > 34) continue;
    const mod97 = passesIbanMod97(raw);
    const hasIbanWord = /\biban\b/.test(lineLower);

    if (mod97 || hasIbanWord) {
      candidates.push({
        category: 'bank_account',
        categoryLabel: CATEGORY_LABELS.bank_account,
        certainty: mod97 ? 'confirmed' : 'uncertain',
        ruleName: mod97 ? 'IBAN ISO 13616 Mod-97' : 'IBAN-Like Alphanumeric Sequence',
        validationNote: mod97
          ? 'Passed ISO 13616 Mod-97 checksum'
          : 'IBAN context present; Mod-97 checksum unverified',
        patternConfidence: mod97 ? 97 : 64,
        priority: mod97 ? 91 : 50,
        start: ibanMatch.index,
        end: ibanMatch.index + raw.length,
        tokenLength: cleanLen,
      });
    }
  }

  const hasBankingContext = hasConfirmedBankingContext(lineLower);
  const isTimestampLine = /\b(?:timestamp|epoch|unix|created_at|updated_at|time_ms)\b/.test(
    lineLower
  );

  // Domestic / generic account numbers (8-17 digits)
  const accountRegex = /(?<![\d.+-])\b\d{8,17}\b(?![\d.-])/g;
  let acctMatch: RegExpExecArray | null;
  while ((acctMatch = accountRegex.exec(lineText)) !== null) {
    const raw = acctMatch[0];
    if (isTimestampLine) continue;
    // Skip obvious ISO-like compact dates YYYYMMDD (8 digits starting with 19xx/20xx)
    if (raw.length === 8 && /^(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])$/.test(raw)) {
      continue;
    }

    if (hasBankingContext) {
      candidates.push({
        category: 'bank_account',
        categoryLabel: CATEGORY_LABELS.bank_account,
        certainty: 'confirmed',
        ruleName: 'Contextual Bank / Routing Identifier',
        validationNote: `Banking context detected with ${raw.length}-digit identifier`,
        patternConfidence: 88,
        priority: 84,
        start: acctMatch.index,
        end: acctMatch.index + raw.length,
        tokenLength: raw.length,
      });
      } else if (raw.length >= 9) {
      // Do NOT automatically treat every long number as a confirmed bank account!
      candidates.push({
        category: 'bank_account',
        categoryLabel: CATEGORY_LABELS.bank_account,
        certainty: 'uncertain',
        ruleName: 'Unverified Long Numeric Sequence',
        validationNote: `${raw.length}-digit number without banking context or checksum`,
        patternConfidence: 52,
        priority: 30,
        start: acctMatch.index,
        end: acctMatch.index + raw.length,
        tokenLength: raw.length,
      });
    }
  }

  // 7. PEM Private Key Header / Line Detection (Priority 100)
  const pemHeaderRegex = /-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY-----/g;
  let pemMatch: RegExpExecArray | null;
  while ((pemMatch = pemHeaderRegex.exec(lineText)) !== null) {
    candidates.push({
      category: 'api_key',
      categoryLabel: CATEGORY_LABELS.api_key,
      certainty: 'confirmed',
      ruleName: 'PEM Private Key Header',
      validationNote: 'Matched PEM private key block header',
      patternConfidence: 99,
      priority: 100,
      start: pemMatch.index,
      end: pemMatch.index + pemMatch[0].length,
      tokenLength: pemMatch[0].length,
    });
  }

  // 8. US Social Security Number (SSN) (Priority 94)
  const ssnHyphenRegex = /(?<!\d)(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)/g;
  let ssnMatch: RegExpExecArray | null;
  while ((ssnMatch = ssnHyphenRegex.exec(lineText)) !== null) {
    candidates.push({
      category: 'bank_account',
      categoryLabel: CATEGORY_LABELS.bank_account,
      certainty: 'confirmed',
      ruleName: 'US Social Security Number (SSN)',
      validationNote: 'Matched SSN 3-2-4 structure and area/group bounds',
      patternConfidence: 94,
      priority: 94,
      start: ssnMatch.index,
      end: ssnMatch.index + ssnMatch[0].length,
      tokenLength: ssnMatch[0].length,
    });
  }
  const hasSsnContext = /\b(?:ssn|social\s+security(?:\s+number)?)\b/.test(lineLower);
  if (hasSsnContext) {
    const ssnCompactRegex = /(?<!\d)\d{9}(?!\d)/g;
    let ssnCMatch: RegExpExecArray | null;
    while ((ssnCMatch = ssnCompactRegex.exec(lineText)) !== null) {
      candidates.push({
        category: 'bank_account',
        categoryLabel: CATEGORY_LABELS.bank_account,
        certainty: 'confirmed',
        ruleName: 'US Social Security Number (SSN)',
        validationNote: 'Explicit SSN context with 9-digit identifier',
        patternConfidence: 92,
        priority: 93,
        start: ssnCMatch.index,
        end: ssnCMatch.index + ssnCMatch[0].length,
        tokenLength: ssnCMatch[0].length,
      });
    }
  }

  // 9. One-Time Password (OTP) & PIN / Passcode (Priority 91)
  const hasOtpContext =
    /\b(?:otp|one[\s-]?time[\s-]?(?:password|passcode|code|pin)|verification\s+code|2fa\s*(?:code)?|mfa\s*(?:code)?|auth\s+code)\b/.test(
      lineLower
    );
  const hasPinContext = /\b(?:pin|passcode)\b/.test(lineLower);
  if (hasOtpContext || hasPinContext) {
    const shortCodeRegex = /(?<!\d)\d{4,8}(?!\d)/g;
    let codeMatch: RegExpExecArray | null;
    while ((codeMatch = shortCodeRegex.exec(lineText)) !== null) {
      candidates.push({
        category: 'api_key',
        categoryLabel: CATEGORY_LABELS.api_key,
        certainty: 'confirmed',
        ruleName: hasOtpContext ? 'One-Time Password (OTP)' : 'PIN / Passcode',
        validationNote: hasOtpContext
          ? `Explicit OTP context with ${codeMatch[0].length}-digit code`
          : `Explicit PIN/passcode context with ${codeMatch[0].length}-digit value`,
        patternConfidence: hasOtpContext ? 93 : 90,
        priority: 91,
        start: codeMatch.index,
        end: codeMatch.index + codeMatch[0].length,
        tokenLength: codeMatch[0].length,
      });
    }
  }

  // 10. Card Security Code (CVV / CVC / CSC) (Priority 91)
  const hasCvvContext = /\b(?:cvv2?|cvc2?|csc|card\s+security\s+code|security\s+code)\b/.test(
    lineLower
  );
  if (hasCvvContext) {
    const cvvRegex = /(?<!\d)\d{3,4}(?!\d)/g;
    let cvvMatch: RegExpExecArray | null;
    while ((cvvMatch = cvvRegex.exec(lineText)) !== null) {
      candidates.push({
        category: 'payment_card',
        categoryLabel: CATEGORY_LABELS.payment_card,
        certainty: 'confirmed',
        ruleName: 'Card Security Code (CVV/CSC)',
        validationNote: `Explicit CVV/CSC context with ${cvvMatch[0].length}-digit security code`,
        patternConfidence: 93,
        priority: 91,
        start: cvvMatch.index,
        end: cvvMatch.index + cvvMatch[0].length,
        tokenLength: cvvMatch[0].length,
      });
    }
  }

  return candidates;
}

function deduplicateCandidates(rawCandidates: TextDetectionSpan[]): TextDetectionSpan[] {
  if (rawCandidates.length === 0) return [];

  // Sort highest priority and confirmed certainty first for clean deduplication
  const sorted = [...rawCandidates].sort((a, b) => {
    if (a.certainty !== b.certainty) return a.certainty === 'confirmed' ? -1 : 1;
    if (b.priority !== a.priority) return b.priority - a.priority;
    return b.end - b.start - (a.end - a.start);
  });

  const accepted: TextDetectionSpan[] = [];
  for (const cand of sorted) {
    const overlaps = accepted.some(
      (existing) => spanOverlapRatio(cand.start, cand.end, existing.start, existing.end) > 0.35
    );
    if (!overlaps) {
      accepted.push(cand);
    }
  }

  // Re-sort left to right for clean reading order and offset-safe splicing
  accepted.sort((a, b) => a.start - b.start);
  return accepted;
}

export interface DetectTextSpansOptions {
  /**
   * Optional associated context label/description (e.g., from explicit
   * labelledBy/describedBy/controls/owns relationships in an accessibility tree).
   */
  contextHint?: string;
}

const EXPLICIT_LABEL_LINE_REGEX =
  /^(?:[A-Za-z][A-Za-z0-9\s()/-]{0,60}?)\s*:\s*$/;

const STANDALONE_VALUE_LINE_REGEX =
  /^[+\d][\d\s().-]{2,34}$|^[A-Z]{2}\d{2}[\sA-Z0-9-]{11,34}$/;

/**
 * Pure, framework-independent text-span detection reusing the exact same rules
 * as Visual Privacy Engine v0.1. Never includes raw matched text or surrounding
 * sensitive values in the returned span metadata.
 *
 * Multiline text is processed line-by-line while preserving exact global
 * character offsets (including CRLF/LF/CR line endings), supporting:
 * - Full multiline PEM private key blocks.
 * - Bounded previous-line label context ONLY when the previous line is an
 *   explicit label ending in ":" and the current line is a standalone value.
 */
export function detectSensitiveTextSpans(
  text: string,
  options?: DetectTextSpansOptions
): TextDetectionSpan[] {
  if (!text) return [];

  const hintLower = options?.contextHint?.trim()
    ? options.contextHint.trim().toLowerCase()
    : '';

  const allAccepted: TextDetectionSpan[] = [];

  // 1. Detect full multiline PEM private key blocks first so body/footer never survive
  const pemBlockRegex =
    /-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY-----[\s\S]*?-----END\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY-----/g;
  const pemBlockRanges: Array<{ start: number; end: number }> = [];
  let pemBlockMatch: RegExpExecArray | null;
  while ((pemBlockMatch = pemBlockRegex.exec(text)) !== null) {
    const start = pemBlockMatch.index;
    const end = start + pemBlockMatch[0].length;
    pemBlockRanges.push({ start, end });
    allAccepted.push({
      category: 'api_key',
      categoryLabel: CATEGORY_LABELS.api_key,
      certainty: 'confirmed',
      ruleName: 'PEM Private Key Block',
      validationNote: 'Matched complete PEM private key block',
      patternConfidence: 99,
      priority: 100,
      start,
      end,
      tokenLength: end - start,
    });
  }

  // 2. Line-by-line detection with bounded previous-line explicit label context
  const lineBreakRegex = /\r\n|\n|\r/g;
  let lineStart = 0;
  let prevExplicitLabelLower = '';

  while (lineStart <= text.length) {
    lineBreakRegex.lastIndex = lineStart;
    const br = lineBreakRegex.exec(text);
    const lineEnd = br ? br.index : text.length;
    const lineText = text.slice(lineStart, lineEnd);
    const trimmed = lineText.trim();

    if (trimmed.length > 0) {
      const fullyInsidePem = pemBlockRanges.some(
        (r) => lineStart >= r.start && lineEnd <= r.end
      );
      if (!fullyInsidePem) {
        const usePrevLabel =
          prevExplicitLabelLower.length > 0 && STANDALONE_VALUE_LINE_REGEX.test(trimmed);
        const contextParts: string[] = [];
        if (hintLower) contextParts.push(hintLower);
        if (usePrevLabel) contextParts.push(prevExplicitLabelLower);
        contextParts.push(lineText.toLowerCase());
        const lineLower = contextParts.join(' ');

        const rawCandidates = detectInLine(lineText, lineLower);
        const accepted = deduplicateCandidates(rawCandidates);
        for (const cand of accepted) {
          const absStart = lineStart + cand.start;
          const absEnd = lineStart + cand.end;
          const overlapsPem = pemBlockRanges.some(
            (r) => absStart < r.end && absEnd > r.start
          );
          if (!overlapsPem) {
            allAccepted.push({
              ...cand,
              start: absStart,
              end: absEnd,
            });
          }
        }
      }

      // Only carry forward an explicit label line ending with ":" (never ordinary sentences/values)
      if (EXPLICIT_LABEL_LINE_REGEX.test(trimmed)) {
        prevExplicitLabelLower = trimmed.toLowerCase();
      } else {
        prevExplicitLabelLower = '';
      }
    } else {
      // Blank line resets previous-line label propagation
      prevExplicitLabelLower = '';
    }

    if (!br) break;
    lineStart = br.index + br[0].length;
  }

  allAccepted.sort((a, b) => a.start - b.start);
  return allAccepted;
}

export function detectSensitiveRegions(
  lines: OcrLineBox[],
  imageWidth: number,
  imageHeight: number
): RawDetectionCandidate[] {
  const results: RawDetectionCandidate[] = [];
  let seq = 1;

  for (const line of lines) {
    if (!line.words || line.words.length === 0) continue;

    // Reconstruct line text with exact character offsets mapped to OCR word boxes
    const spans: WordCharSpan[] = [];
    let cursor = 0;
    const parts: string[] = [];

    for (let i = 0; i < line.words.length; i++) {
      const w = line.words[i];
      if (!w.text) continue;
      if (parts.length > 0) {
        parts.push(' ');
        cursor += 1;
      }
      const start = cursor;
      parts.push(w.text);
      cursor += w.text.length;
      spans.push({ word: w, start, end: cursor });
    }

    const reconstructed = parts.join('');
    if (!reconstructed.trim()) continue;

    const accepted = detectSensitiveTextSpans(reconstructed);
    if (accepted.length === 0) continue;

    for (const cand of accepted) {
      const resolved = computeSpanBoundingBox(spans, cand.start, cand.end, imageWidth, imageHeight);

      const combined = Math.round(
        resolved.ocrConfidence * 0.35 + cand.patternConfidence * 0.65
      );

      results.push({
        id: `det_${String(seq++).padStart(3, '0')}`,
        category: cand.category,
        categoryLabel: cand.categoryLabel,
        certainty: cand.certainty,
        ruleName: cand.ruleName,
        validationNote: resolved.hasReliableBoundingBox
          ? cand.validationNote
          : `${cand.validationNote} — ${resolved.unreliableReason ?? 'Unreliable bounding box'}`,
        ocrConfidence: resolved.ocrConfidence,
        patternConfidence: cand.patternConfidence,
        combinedConfidence: combined,
        tokenLength: cand.tokenLength,
        bbox: resolved.bbox,
        hasReliableBoundingBox: resolved.hasReliableBoundingBox,
        unreliableReason: resolved.unreliableReason,
      });
    }
  }

  return results;
}
