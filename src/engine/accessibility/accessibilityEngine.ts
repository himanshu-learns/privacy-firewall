import { CATEGORY_LABELS, detectSensitiveTextSpans } from '../detectors';
import { evaluatePolicyDecision } from '../policy';
import { DEFAULT_PRIVACY_POLICY, type PrivacyPolicyConfig, type SensitiveCategory } from '../types';
import {
  buildRelationshipIndex,
  getSemanticProtectionInfo,
  resolveNodeContext,
} from './context';
import { ALIAS_CONFLICT_PREFIX, normalizeAccessibilityTree } from './normalizers';
import {
  ALL_PLACEHOLDER_STRINGS,
  ALLOWED_AUTOCOMPLETE_TOKENS,
  ALLOWED_BOUNDS_KEYS,
  ALLOWED_INPUT_TYPES,
  ALLOWED_RELATIONSHIP_KEYS,
  ALLOWED_STATE_BOOLEAN_KEYS,
  DEFAULT_ACCESSIBILITY_LIMITS,
  getPlaceholderForCategory,
  REDACTED_PLACEHOLDERS,
  type AccessibilityBounds,
  type AccessibilityDetectionRecord,
  type AccessibilityEngineOptions,
  type AccessibilityFailureReasonCode,
  type AccessibilityNodeStates,
  type AccessibilityProcessingResult,
  type AccessibilityRelationships,
  type AccessibilityTreeInput,
  type NormalizedAccessibilityNode,
} from './types';
import {
  hasPercentEncodedSensitiveContent,
  inspectUrlSensitiveSpans,
  looksLikeUrl,
} from './urlDetector';

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function nowMs(): number {
  if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
    return performance.now();
  }
  return Date.now();
}

function stripKnownPlaceholders(text: string): string {
  let out = text;
  for (const ph of ALL_PLACEHOLDER_STRINGS) {
    if (out.includes(ph)) {
      out = out.split(ph).join(' ');
    }
  }
  return out;
}

function isExactPlaceholder(text: string): boolean {
  return ALL_PLACEHOLDER_STRINGS.includes(text.trim());
}

interface TextReplacement {
  start: number;
  end: number;
  replacement: string;
}

function applyReplacements(text: string, replacements: TextReplacement[]): string {
  if (replacements.length === 0) return text;
  const sorted = [...replacements].sort((a, b) => b.start - a.start);
  let out = text;
  for (const rep of sorted) {
    if (rep.start < 0 || rep.end > out.length || rep.end <= rep.start) continue;
    out = out.slice(0, rep.start) + rep.replacement + out.slice(rep.end);
  }
  return out;
}

function isValidInputType(value: string): boolean {
  return ALLOWED_INPUT_TYPES.has(value.trim().toLowerCase());
}

function isValidAutocomplete(value: string): boolean {
  const trimmed = value.trim().toLowerCase();
  if (!trimmed) return false;
  const tokens = trimmed.split(/\s+/);
  return tokens.length > 0 && tokens.every((t) => ALLOWED_AUTOCOMPLETE_TOKENS.has(t));
}

function validateBoundsValue(
  bounds: unknown,
  path: string
): { ok: true } | { ok: false; code: AccessibilityFailureReasonCode; message: string } {
  if (bounds === undefined || bounds === null) return { ok: true };
  if (!isPlainObject(bounds)) {
    return {
      ok: false,
      code: 'INVALID_BOUNDS',
      message: `Node at ${path} has a non-object bounds property.`,
    };
  }
  const keys = Object.keys(bounds);
  for (const key of keys) {
    if (!ALLOWED_BOUNDS_KEYS.has(key)) {
      return {
        ok: false,
        code: 'INVALID_BOUNDS',
        message: `Node at ${path} contains an unexpected bounds property.`,
      };
    }
  }
  if (keys.length !== 4) {
    return {
      ok: false,
      code: 'INVALID_BOUNDS',
      message: `Node at ${path} is missing required numeric bounds properties.`,
    };
  }
  for (const key of ['x', 'y', 'width', 'height'] as const) {
    const val = bounds[key];
    if (typeof val !== 'number' || !Number.isFinite(val)) {
      return {
        ok: false,
        code: 'INVALID_BOUNDS',
        message: `Node at ${path} has a non-finite or non-numeric bounds coordinate.`,
      };
    }
  }
  if ((bounds.width as number) < 0 || (bounds.height as number) < 0) {
    return {
      ok: false,
      code: 'INVALID_BOUNDS',
      message: `Node at ${path} has negative bounds dimensions.`,
    };
  }
  return { ok: true };
}

function validateStatesValue(
  states: unknown,
  path: string
): { ok: true } | { ok: false; code: AccessibilityFailureReasonCode; message: string } {
  if (states === undefined) return { ok: true };
  if (!isPlainObject(states)) {
    return {
      ok: false,
      code: 'INVALID_STATES',
      message: `Node at ${path} has a non-object states property.`,
    };
  }
  for (const [key, val] of Object.entries(states)) {
    if (val === undefined) continue;
    if (key === 'checked') {
      if (val !== true && val !== false && val !== 'mixed') {
        return {
          ok: false,
          code: 'INVALID_STATES',
          message: `Node at ${path} has an invalid value for state "checked".`,
        };
      }
    } else if (ALLOWED_STATE_BOOLEAN_KEYS.has(key)) {
      if (typeof val !== 'boolean') {
        return {
          ok: false,
          code: 'INVALID_STATES',
          message: `Node at ${path} has a non-boolean value for state "${key}".`,
        };
      }
    } else {
      return {
        ok: false,
        code: 'INVALID_STATES',
        message: `Node at ${path} contains an unallowlisted states property.`,
      };
    }
  }
  return { ok: true };
}

function validateRelationshipsValue(
  rels: unknown,
  path: string
): { ok: true } | { ok: false; code: AccessibilityFailureReasonCode; message: string } {
  if (rels === undefined) return { ok: true };
  if (!isPlainObject(rels)) {
    return {
      ok: false,
      code: 'INVALID_SCHEMA',
      message: `Node at ${path} has a non-object relationships property.`,
    };
  }
  for (const [key, val] of Object.entries(rels)) {
    if (val === undefined) continue;
    if (!ALLOWED_RELATIONSHIP_KEYS.has(key)) {
      return {
        ok: false,
        code: 'INVALID_SCHEMA',
        message: `Node at ${path} contains an unallowlisted relationships property.`,
      };
    }
    if (!Array.isArray(val)) {
      return {
        ok: false,
        code: 'INVALID_SCHEMA',
        message: `Node at ${path} has a non-array relationship "${key}".`,
      };
    }
    for (const item of val) {
      if (typeof item !== 'string' || !item.trim()) {
        return {
          ok: false,
          code: 'INVALID_SCHEMA',
          message: `Node at ${path} contains a malformed identifier in relationship "${key}".`,
        };
      }
    }
  }
  return { ok: true };
}

function cloneBounds(bounds: NormalizedAccessibilityNode['bounds']): AccessibilityBounds | null | undefined {
  if (bounds === null) return null;
  if (!bounds) return undefined;
  if (
    typeof bounds.x !== 'number' ||
    typeof bounds.y !== 'number' ||
    typeof bounds.width !== 'number' ||
    typeof bounds.height !== 'number' ||
    !Number.isFinite(bounds.x) ||
    !Number.isFinite(bounds.y) ||
    !Number.isFinite(bounds.width) ||
    !Number.isFinite(bounds.height) ||
    bounds.width < 0 ||
    bounds.height < 0
  ) {
    return undefined;
  }
  return {
    x: bounds.x,
    y: bounds.y,
    width: bounds.width,
    height: bounds.height,
  };
}

function cloneStates(states: NormalizedAccessibilityNode['states']): AccessibilityNodeStates | undefined {
  if (!states || !isPlainObject(states)) return undefined;
  const out: AccessibilityNodeStates = {};
  for (const [key, val] of Object.entries(states)) {
    if (key === 'checked' && (val === true || val === false || val === 'mixed')) {
      out.checked = val;
    } else if (ALLOWED_STATE_BOOLEAN_KEYS.has(key) && typeof val === 'boolean') {
      (out as Record<string, unknown>)[key] = val;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function cloneRelationships(
  rels: NormalizedAccessibilityNode['relationships']
): AccessibilityRelationships | undefined {
  if (!rels || !isPlainObject(rels)) return undefined;
  const out: AccessibilityRelationships = {};
  for (const key of ['labelledBy', 'describedBy', 'controls', 'owns'] as const) {
    const arr = rels[key];
    if (!Array.isArray(arr)) continue;
    const deduped: string[] = [];
    const seen = new Set<string>();
    for (const item of arr) {
      if (typeof item !== 'string') continue;
      const trimmed = item.trim();
      if (!trimmed || seen.has(trimmed)) continue;
      seen.add(trimmed);
      deduped.push(trimmed);
    }
    if (deduped.length > 0) out[key] = deduped;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

interface StructuralSnapshotEntry {
  nodePath: string;
  id: string;
  role: string;
  rawRole?: string;
  childCount: number;
  boundsJson: string;
  statesJson: string;
  relsJson: string;
}

function snapshotStructure(root: NormalizedAccessibilityNode): StructuralSnapshotEntry[] {
  const entries: StructuralSnapshotEntry[] = [];
  const visited = new WeakSet<object>();
  function walk(node: NormalizedAccessibilityNode, path: string): void {
    if (!node || typeof node !== 'object' || visited.has(node)) return;
    visited.add(node);
    entries.push({
      nodePath: path,
      id: node.id,
      role: node.role,
      rawRole: node.rawRole,
      childCount: Array.isArray(node.children) ? node.children.length : 0,
      boundsJson: JSON.stringify(cloneBounds(node.bounds) ?? null),
      statesJson: JSON.stringify(cloneStates(node.states) ?? null),
      relsJson: JSON.stringify(cloneRelationships(node.relationships) ?? null),
    });
    if (Array.isArray(node.children)) {
      for (let i = 0; i < node.children.length; i++) {
        walk(node.children[i], `${path}.children[${i}]`);
      }
    }
  }
  walk(root, 'root');
  return entries;
}

function buildBlockedResult(
  verificationStatus: 'INSUFFICIENT_COVERAGE' | 'REVIEW_REQUIRED' | 'FAILED',
  verificationNote: string,
  failureReasonCode: AccessibilityFailureReasonCode,
  startMs: number,
  partial: {
    nodesScanned?: number;
    fieldsScanned?: number;
    detections?: AccessibilityDetectionRecord[];
  } = {}
): AccessibilityProcessingResult {
  const detections = partial.detections ?? [];
  const confirmedDetections = detections.filter((d) => d.certainty === 'confirmed');
  const uncertainDetections = detections.filter((d) => d.certainty === 'uncertain');
  const categoriesDetected = Array.from(
    new Set(detections.map((d) => d.category))
  ) as SensitiveCategory[];

  const status: AccessibilityProcessingResult['status'] =
    verificationStatus === 'INSUFFICIENT_COVERAGE'
      ? 'insufficient_coverage'
      : verificationStatus === 'REVIEW_REQUIRED'
        ? 'review_required'
        : 'failed';

  return {
    status,
    verificationStatus,
    verified: false,
    exportable: false,
    verificationNote,
    errorMessage: verificationNote,
    failureReasonCode,
    durationMs: Math.max(0, Math.round(nowMs() - startMs)),
    nodesScanned: partial.nodesScanned ?? 0,
    fieldsScanned: partial.fieldsScanned ?? 0,
    detections,
    confirmedDetections,
    uncertainDetections,
    redactedCount: detections.filter((d) => d.redacted && d.verifiedRedaction).length,
    categoriesDetected,
    sanitizedTree: null,
  };
}

function validateAndCountTree(
  root: unknown,
  limits: { maxDepth: number; maxNodes: number; maxFieldLength: number }
): { ok: true; nodeCount: number } | { ok: false; code: AccessibilityFailureReasonCode; message: string } {
  if (!isPlainObject(root)) {
    return {
      ok: false,
      code: 'INVALID_SCHEMA',
      message: 'Accessibility tree root must be a plain object.',
    };
  }

  const visited = new WeakSet<object>();
  let nodeCount = 0;

  function checkFieldLen(val: unknown, label: string): string | null {
    if (typeof val === 'string' && val.length > limits.maxFieldLength) {
      return `Field "${label}" exceeds maxFieldLength (${limits.maxFieldLength}).`;
    }
    return null;
  }

  function walk(node: unknown, depth: number, path: string): { ok: true } | { ok: false; code: AccessibilityFailureReasonCode; message: string } {
    if (!isPlainObject(node)) {
      return {
        ok: false,
        code: 'INVALID_SCHEMA',
        message: `Node at ${path} is not a plain object.`,
      };
    }
    if (visited.has(node)) {
      return {
        ok: false,
        code: 'CIRCULAR_REFERENCE',
        message: `Circular reference detected at ${path}.`,
      };
    }
    visited.add(node);
    if (depth > limits.maxDepth) {
      return {
        ok: false,
        code: 'MAX_DEPTH_EXCEEDED',
        message: `Accessibility tree depth exceeded limit (${limits.maxDepth}).`,
      };
    }
    nodeCount += 1;
    if (nodeCount > limits.maxNodes) {
      return {
        ok: false,
        code: 'MAX_NODES_EXCEEDED',
        message: `Accessibility tree node count exceeded limit (${limits.maxNodes}).`,
      };
    }

    if (typeof node.id !== 'string' || !node.id.trim()) {
      return {
        ok: false,
        code: 'INVALID_SCHEMA',
        message: `Node at ${path} is missing a valid string id.`,
      };
    }
    if (typeof node.role !== 'string' || !node.role.trim()) {
      return {
        ok: false,
        code: 'INVALID_SCHEMA',
        message: `Node at ${path} is missing a valid string role.`,
      };
    }

    const fieldErr =
      checkFieldLen(node.name, `${path}.name`) ??
      checkFieldLen(node.value, `${path}.value`) ??
      checkFieldLen(node.description, `${path}.description`) ??
      checkFieldLen(node.placeholder, `${path}.placeholder`) ??
      checkFieldLen(node.url, `${path}.url`) ??
      checkFieldLen(node.id, `${path}.id`) ??
      checkFieldLen(node.rawRole, `${path}.rawRole`);
    if (fieldErr) {
      return { ok: false, code: 'MAX_FIELD_LENGTH_EXCEEDED', message: fieldErr };
    }

    const boundsErr = validateBoundsValue(node.bounds, path);
    if (!boundsErr.ok) return boundsErr;

    const statesErr = validateStatesValue(node.states, path);
    if (!statesErr.ok) return statesErr;

    const relsErr = validateRelationshipsValue(node.relationships, path);
    if (!relsErr.ok) return relsErr;

    if (isPlainObject(node.attributes)) {
      for (const [k, v] of Object.entries(node.attributes)) {
        if (k === 'extra' && isPlainObject(v)) {
          for (const [ek, ev] of Object.entries(v)) {
            const keyLenErr = checkFieldLen(ek, `${path}.attributes.extra[key]`);
            if (keyLenErr) {
              return { ok: false, code: 'MAX_FIELD_LENGTH_EXCEEDED', message: keyLenErr };
            }
            const extraErr = checkFieldLen(ev, `${path}.attributes.extra[value]`);
            if (extraErr) {
              return { ok: false, code: 'MAX_FIELD_LENGTH_EXCEEDED', message: extraErr };
            }
          }
        } else {
          const attrErr = checkFieldLen(v, `${path}.attributes.${k}`);
          if (attrErr) {
            return { ok: false, code: 'MAX_FIELD_LENGTH_EXCEEDED', message: attrErr };
          }
        }
      }
    }

    if (node.children !== undefined) {
      if (!Array.isArray(node.children)) {
        return {
          ok: false,
          code: 'INVALID_SCHEMA',
          message: `Node at ${path} has a non-array children property.`,
        };
      }
      for (let i = 0; i < node.children.length; i++) {
        const res = walk(node.children[i], depth + 1, `${path}.children[${i}]`);
        if (!res.ok) return res;
      }
    }

    return { ok: true };
  }

  const out = walk(root, 0, 'root');
  if (!out.ok) return out;
  return { ok: true, nodeCount };
}

function recordEphemeralSecret(set: Set<string>, raw: string | null | undefined, isMandatorySecret = false): void {
  if (!raw) return;
  const trimmed = raw.trim();
  if (!trimmed || isExactPlaceholder(trimmed)) return;
  if (isMandatorySecret || trimmed.length >= 4) {
    set.add(trimmed);
  }
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function textContainsShortSecret(text: string, shortSecrets: Set<string>): boolean {
  if (!text || shortSecrets.size === 0) return false;
  const cleaned = stripKnownPlaceholders(text);
  const trimmed = cleaned.trim();
  if (!trimmed) return false;

  for (const secret of shortSecrets) {
    if (!secret) continue;
    if (secret.length === 1) {
      if (trimmed === secret) return true;
      continue;
    }
    if (trimmed === secret) return true;
    // Word-boundary-safe check for 2-3 character mandatory secrets echoed in notes/hints
    const rx = new RegExp(`(?:^|[^A-Za-z0-9])${escapeRegExp(secret)}(?:$|[^A-Za-z0-9])`, 'i');
    if (rx.test(cleaned)) return true;
  }
  return false;
}

function textContainsSecret(
  text: string,
  ephemeralSecrets: Set<string>,
  checkExactShortSecrets: boolean
): boolean {
  if (!text) return false;
  const cleaned = stripKnownPlaceholders(text);
  if (!cleaned.trim()) return false;
  const cleanedLower = cleaned.toLowerCase();

  for (const secret of ephemeralSecrets) {
    if (secret.length < 4) {
      if (checkExactShortSecrets && textContainsShortSecret(cleaned, new Set([secret]))) return true;
      continue;
    }
    const secretLower = secret.toLowerCase();
    if (cleanedLower.includes(secretLower)) return true;

    const encoded = encodeURIComponent(secret).toLowerCase();
    if (encoded !== secretLower && cleanedLower.includes(encoded)) return true;
  }
  return false;
}

function valueContainsSensitivePattern(raw: string): boolean {
  if (!raw) return false;
  const urlCheck = inspectUrlSensitiveSpans(raw, looksLikeUrl(raw));
  if (urlCheck.findings.length > 0) return true;
  if (hasPercentEncodedSensitiveContent(raw)) return true;
  const spans = detectSensitiveTextSpans(raw, { contextHint: '' });
  return spans.length > 0;
}

export interface VerificationCheckOutput {
  ok: boolean;
  reason?: string;
  failureReasonCode?: AccessibilityFailureReasonCode;
}

/**
 * Strong post-redaction verifier (Refinement 4):
 * 1. Recursively inspects every permitted output field in `sanitizedTree`.
 * 2. Re-runs text-span, URL, and percent-encoded detectors after stripping placeholders.
 * 3. Checks cross-field survival of all redacted ephemeral secrets (raw & encoded).
 * 4. Confirms semantic password/OTP/CVV fields are strictly redacted.
 * 5. Confirms structural IDs, roles, bounds, states, relationships, and child ordering.
 * 6. Confirms serialized detection metadata and notes leak zero raw sensitive values.
 */
export function verifySanitizedAccessibilityTree(params: {
  originalSnapshot: StructuralSnapshotEntry[];
  sanitizedTree: NormalizedAccessibilityNode;
  policy: PrivacyPolicyConfig;
  ephemeralSecrets: Set<string>;
  mandatoryShortSecrets: Set<string>;
  detections: AccessibilityDetectionRecord[];
  verificationNote?: string;
}): VerificationCheckOutput {
  const {
    originalSnapshot,
    sanitizedTree,
    policy,
    ephemeralSecrets,
    mandatoryShortSecrets,
    detections,
    verificationNote,
  } = params;

  // 1. Structural skeleton verification (node count, id, role, rawRole, bounds, states, relationships, ordering)
  const sanitizedSnapshot = snapshotStructure(sanitizedTree);
  if (sanitizedSnapshot.length !== originalSnapshot.length) {
    return { ok: false, reason: 'Sanitized tree node count does not match original tree.' };
  }
  for (let i = 0; i < originalSnapshot.length; i++) {
    const a = originalSnapshot[i];
    const b = sanitizedSnapshot[i];
    if (
      a.nodePath !== b.nodePath ||
      a.id !== b.id ||
      a.role !== b.role ||
      a.rawRole !== b.rawRole ||
      a.childCount !== b.childCount ||
      a.boundsJson !== b.boundsJson ||
      a.statesJson !== b.statesJson ||
      a.relsJson !== b.relsJson
    ) {
      return {
        ok: false,
        reason: `Structural mismatch detected at ${a.nodePath} during post-redaction verification.`,
      };
    }
  }

  // 2. Build relationship index on sanitized tree for context-aware re-scan
  const sanitizedIndex = buildRelationshipIndex(sanitizedTree);
  const visited = new WeakSet<object>();

  function verifyField(
    rawVal: string | null | undefined,
    fieldPath: string,
    treatAsUrl: boolean,
    contextHint: string
  ): VerificationCheckOutput {
    if (typeof rawVal !== 'string' || !rawVal) return { ok: true };
    if (isExactPlaceholder(rawVal)) return { ok: true };

    // Check ephemeral cross-field secret survival (including percent-encoded form)
    if (textContainsSecret(rawVal, ephemeralSecrets, false)) {
      return {
        ok: false,
        reason: `Post-redaction verification detected surviving redacted value in ${fieldPath}.`,
        failureReasonCode: 'VERIFICATION_FAILED',
      };
    }
    if (mandatoryShortSecrets.size > 0 && textContainsShortSecret(rawVal, mandatoryShortSecrets)) {
      return {
        ok: false,
        reason: `Post-redaction verification detected an echoed short protected secret in ${fieldPath}.`,
        failureReasonCode: 'ECHOED_SHORT_SECRET',
      };
    }

    const stripped = stripKnownPlaceholders(rawVal);

    // Re-check URL & percent-encoded secrets on rawVal so [REDACTED:*] placeholders
    // remain recognizable by isAlreadyPlaceholder() rather than turning into spaces
    const urlCheck = inspectUrlSensitiveSpans(rawVal, treatAsUrl || looksLikeUrl(rawVal));
    for (const f of urlCheck.findings) {
      const decision = evaluatePolicyDecision(f.category, f.certainty, policy);
      if (decision.shouldRedact || decision.requiresReview) {
        return {
          ok: false,
          reason: `Post-redaction verification found residual URL secret in ${fieldPath}.`,
        };
      }
    }

    if (hasPercentEncodedSensitiveContent(stripped)) {
      return {
        ok: false,
        reason: `Post-redaction verification found residual percent-encoded sensitive data in ${fieldPath}.`,
      };
    }

    // Re-check standard sensitive text patterns
    const spans = detectSensitiveTextSpans(stripped, { contextHint });
    for (const sp of spans) {
      const decision = evaluatePolicyDecision(sp.category, sp.certainty, policy);
      if (decision.shouldRedact || decision.requiresReview) {
        return {
          ok: false,
          reason: `Post-redaction verification found residual ${sp.category} pattern in ${fieldPath}.`,
        };
      }
    }

    return { ok: true };
  }

  function walk(node: NormalizedAccessibilityNode, path: string): VerificationCheckOutput {
    if (!node || typeof node !== 'object' || visited.has(node)) {
      return { ok: false, reason: `Invalid or cyclic node in sanitized tree at ${path}.` };
    }
    visited.add(node);

    // Strict allowlist check: unknownFields must never survive on verified output
    if (node.unknownFields !== undefined) {
      return {
        ok: false,
        reason: `Unclassified unknownFields remained on sanitized node at ${path}.`,
      };
    }

    const sem = getSemanticProtectionInfo(node);
    if (sem.isMandatory && typeof node.value === 'string' && node.value.length > 0) {
      if (node.value !== REDACTED_PLACEHOLDERS.protected_field) {
        return {
          ok: false,
          reason: `Mandatory protected control at ${path} was not fully redacted.`,
        };
      }
    }

    // Strict allowlist verification on bounds, states, relationships, inputType, autocomplete
    const boundsRes = validateBoundsValue(node.bounds, path);
    if (!boundsRes.ok) {
      return { ok: false, reason: boundsRes.message, failureReasonCode: boundsRes.code };
    }
    const statesRes = validateStatesValue(node.states, path);
    if (!statesRes.ok) {
      return { ok: false, reason: statesRes.message, failureReasonCode: statesRes.code };
    }
    const relsRes = validateRelationshipsValue(node.relationships, path);
    if (!relsRes.ok) {
      return { ok: false, reason: relsRes.message, failureReasonCode: relsRes.code };
    }
    if (node.relationships) {
      for (const [relKey, relList] of Object.entries(node.relationships)) {
        if (!Array.isArray(relList)) continue;
        for (let i = 0; i < relList.length; i++) {
          const res = verifyField(relList[i], `${path}.relationships.${relKey}[${i}]`, looksLikeUrl(relList[i]), '');
          if (!res.ok) {
            return {
              ok: false,
              reason: `Post-redaction verification rejected sensitive identifier in ${path}.relationships.${relKey}.`,
              failureReasonCode: res.failureReasonCode ?? 'SENSITIVE_RELATIONSHIP_ID',
            };
          }
        }
      }
    }

    if (node.attributes?.inputType !== undefined && !isValidInputType(node.attributes.inputType)) {
      return {
        ok: false,
        reason: `Post-redaction verification rejected unallowlisted inputType at ${path}.`,
        failureReasonCode: 'INVALID_ATTRIBUTE',
      };
    }
    if (node.attributes?.autocomplete !== undefined && !isValidAutocomplete(node.attributes.autocomplete)) {
      return {
        ok: false,
        reason: `Post-redaction verification rejected unallowlisted autocomplete token at ${path}.`,
        failureReasonCode: 'INVALID_ATTRIBUTE',
      };
    }

    const { contextHint } = resolveNodeContext(node, sanitizedIndex);

    const checks: Array<[string | null | undefined, string, boolean]> = [
      [node.id, `${path}.id`, false],
      [node.rawRole, `${path}.rawRole`, false],
      [node.name, `${path}.name`, false],
      [node.value, `${path}.value`, false],
      [node.description, `${path}.description`, false],
      [node.placeholder, `${path}.placeholder`, false],
      [node.url, `${path}.url`, true],
      [node.attributes?.roleDescription, `${path}.attributes.roleDescription`, false],
      [node.attributes?.className, `${path}.attributes.className`, false],
      [node.attributes?.tagName, `${path}.attributes.tagName`, false],
    ];

    for (const [val, fieldPath, isUrl] of checks) {
      const res = verifyField(val, fieldPath, isUrl, contextHint);
      if (!res.ok) return res;
    }

    if (node.attributes?.extra) {
      for (const [k, v] of Object.entries(node.attributes.extra)) {
        const keyRes = verifyField(k, `${path}.attributes.extra[key]`, looksLikeUrl(k), '');
        if (!keyRes.ok) {
          return {
            ok: false,
            reason: `Post-redaction verification rejected sensitive attributes.extra key at ${path}.`,
            failureReasonCode: keyRes.failureReasonCode ?? 'SENSITIVE_EXTRA_KEY',
          };
        }
        if (typeof v === 'string') {
          const res = verifyField(v, `${path}.attributes.extra[value]`, looksLikeUrl(v), `${k} ${contextHint}`);
          if (!res.ok) return res;
        } else if (typeof v === 'number' && Number.isFinite(v)) {
          const asStr = String(v);
          if (asStr.length >= 8) {
            const res = verifyField(asStr, `${path}.attributes.extra[value]`, false, `${k} ${contextHint}`);
            if (!res.ok) return res;
          }
        }
      }
    }

    if (Array.isArray(node.children)) {
      for (let i = 0; i < node.children.length; i++) {
        const res = walk(node.children[i], `${path}.children[${i}]`);
        if (!res.ok) return res;
      }
    }

    return { ok: true };
  }

  const walkRes = walk(sanitizedTree, 'root');
  if (!walkRes.ok) return walkRes;

  // 3. Verify serialized detection metadata and verificationNote leak ZERO raw secrets
  const serializedMeta = JSON.stringify({ detections, verificationNote: verificationNote ?? '' });
  if (textContainsSecret(serializedMeta, ephemeralSecrets, false)) {
    return {
      ok: false,
      reason: 'Post-redaction verification detected sensitive value leakage in metadata.',
      failureReasonCode: 'VERIFICATION_FAILED',
    };
  }
  if (mandatoryShortSecrets.size > 0) {
    if (textContainsShortSecret(verificationNote ?? '', mandatoryShortSecrets)) {
      return {
        ok: false,
        reason: 'Post-redaction verification detected short protected secret leakage in verification note.',
        failureReasonCode: 'ECHOED_SHORT_SECRET',
      };
    }
    for (const det of detections) {
      if (
        textContainsShortSecret(det.nodeId, mandatoryShortSecrets) ||
        textContainsShortSecret(det.fieldName, mandatoryShortSecrets)
      ) {
        return {
          ok: false,
          reason: 'Post-redaction verification detected short protected secret leakage in metadata.',
          failureReasonCode: 'ECHOED_SHORT_SECRET',
        };
      }
    }
  }

  return { ok: true };
}

/**
 * Pure, local-first, fail-closed Accessibility Privacy Engine.
 * Zero dependency on React, DOM, Canvas, Tesseract, or network APIs.
 */
export function sanitizeAccessibilityTree(
  input: AccessibilityTreeInput,
  policy: PrivacyPolicyConfig = DEFAULT_PRIVACY_POLICY,
  options: AccessibilityEngineOptions = {}
): AccessibilityProcessingResult {
  const startMs = nowMs();

  try {
    if (!isPlainObject(input) || input.schemaVersion !== '1.0') {
      return buildBlockedResult(
        'FAILED',
        'Invalid accessibility tree input: expected schemaVersion "1.0" with a root node.',
        'INVALID_SCHEMA',
        startMs
      );
    }

    if (input.root === null || input.root === undefined) {
      return buildBlockedResult(
        'INSUFFICIENT_COVERAGE',
        'No accessibility root node was provided. Export is blocked.',
        'EMPTY_TREE',
        startMs
      );
    }

    const limits = {
      maxDepth: options.maxDepth ?? DEFAULT_ACCESSIBILITY_LIMITS.maxDepth,
      maxNodes: options.maxNodes ?? DEFAULT_ACCESSIBILITY_LIMITS.maxNodes,
      maxFieldLength: options.maxFieldLength ?? DEFAULT_ACCESSIBILITY_LIMITS.maxFieldLength,
    };
    const strictUnknownFields = options.strictUnknownFields !== false;
    const itemOverrides = options.itemOverrides ?? {};

    const validation = validateAndCountTree(input.root, limits);
    if (!validation.ok) {
      return buildBlockedResult(
        'FAILED',
        validation.message,
        validation.code,
        startMs
      );
    }

    const originalSnapshot = snapshotStructure(input.root);
    const relIndex = buildRelationshipIndex(input.root);

    if (relIndex.duplicateIds.size > 0) {
      const pathSummary =
        relIndex.duplicatePaths.length > 0
          ? relIndex.duplicatePaths.join(', ')
          : 'multiple locations';
      return buildBlockedResult(
        'REVIEW_REQUIRED',
        `Export blocked pending manual review: duplicate node IDs detected at ${pathSummary}. Relationship resolution cannot proceed safely.`,
        'DUPLICATE_NODE_ID',
        startMs
      );
    }

    const detections: AccessibilityDetectionRecord[] = [];
    const ephemeralSecrets = new Set<string>();
    const mandatoryShortSecrets = new Set<string>();
    let seq = 1;
    let nodesScanned = 0;
    let fieldsScanned = 0;
    let contentFieldsScanned = 0;
    let reviewRequired = false;
    let reviewReasonCode: AccessibilityFailureReasonCode | undefined;
    const reviewReasons: string[] = [];

    const markReview = (code: AccessibilityFailureReasonCode, reason: string) => {
      reviewRequired = true;
      if (!reviewReasonCode) reviewReasonCode = code;
      if (!reviewReasons.includes(reason)) reviewReasons.push(reason);
    };

    const nextDetId = () => `a11y_${String(seq++).padStart(3, '0')}`;

    function sanitizeTextField(params: {
      text: string;
      nodeId: string;
      nodePath: string;
      fieldName: string;
      contextHint: string;
      contextSource: AccessibilityDetectionRecord['contextSource'];
      treatAsUrl: boolean;
      isStructuralIdentifier?: boolean;
      structuralFailureCode?: AccessibilityFailureReasonCode;
      structuralReasonLabel?: string;
      isNodeIdRedacted?: boolean;
      extraKeyRedacted?: boolean;
    }): string {
      const {
        text,
        nodeId,
        nodePath,
        fieldName,
        contextHint,
        contextSource,
        treatAsUrl,
        isStructuralIdentifier = false,
        structuralFailureCode = 'SENSITIVE_STRUCTURAL_IDENTIFIER',
        structuralReasonLabel = 'Review Required (Structural Identifier)',
        isNodeIdRedacted = false,
        extraKeyRedacted = false,
      } = params;

      if (!text) return text;
      fieldsScanned += 1;
      if (!isStructuralIdentifier) {
        contentFieldsScanned += 1;
      }

      const replacements: TextReplacement[] = [];

      // 1. URL / encoded-data inspection (Refinement 2)
      const urlOut = inspectUrlSensitiveSpans(text, treatAsUrl);
      for (const uf of urlOut.findings) {
        const detId = nextDetId();
        const decision = evaluatePolicyDecision(uf.category, uf.certainty, policy);
        const hasOverride = Object.prototype.hasOwnProperty.call(itemOverrides, detId);
        const shouldRedact = hasOverride ? itemOverrides[detId] : decision.shouldRedact;

        if (isStructuralIdentifier && (shouldRedact || decision.requiresReview || uf.certainty === 'confirmed')) {
          for (const sec of uf.ephemeralSecrets) {
            recordEphemeralSecret(ephemeralSecrets, sec);
          }
          recordEphemeralSecret(ephemeralSecrets, text);
          markReview(
            structuralFailureCode,
            `Sensitive data detected inside structural field "${fieldName}" at ${nodePath}`
          );
          detections.push({
            id: detId,
            nodeId,
            nodePath,
            fieldName,
            category: uf.category,
            categoryLabel: uf.categoryLabel,
            certainty: uf.certainty,
            ruleName: uf.ruleName,
            validationNote: uf.validationNote,
            patternConfidence: uf.patternConfidence,
            tokenLength: uf.tokenLength,
            start: uf.start,
            end: uf.end,
            isSemanticProtected: false,
            policyEnabled: decision.policyEnabled,
            redacted: false,
            redactionAction: 'blocked_review',
            redactionStatusLabel: structuralReasonLabel,
            verifiedRedaction: false,
            contextSource: 'url',
            ...(isNodeIdRedacted ? { isNodeIdRedacted: true } : {}),
            ...(extraKeyRedacted ? { extraKeyRedacted: true } : {}),
          });
          continue;
        }

        if (shouldRedact) {
          replacements.push({ start: uf.start, end: uf.end, replacement: uf.placeholder });
          for (const sec of uf.ephemeralSecrets) {
            recordEphemeralSecret(ephemeralSecrets, sec);
          }
          detections.push({
            id: detId,
            nodeId,
            nodePath,
            fieldName,
            category: uf.category,
            categoryLabel: uf.categoryLabel,
            certainty: uf.certainty,
            ruleName: uf.ruleName,
            validationNote: uf.validationNote,
            patternConfidence: uf.patternConfidence,
            tokenLength: uf.tokenLength,
            start: uf.start,
            end: uf.end,
            isSemanticProtected: false,
            policyEnabled: decision.policyEnabled,
            redacted: true,
            redactionAction: 'replaced_url_component',
            redactionStatusLabel: 'Redacted (URL Component)',
            verifiedRedaction: true,
            contextSource: 'url',
            ...(isNodeIdRedacted ? { isNodeIdRedacted: true } : {}),
            ...(extraKeyRedacted ? { extraKeyRedacted: true } : {}),
          });
        } else if (hasOverride && itemOverrides[detId] === false && uf.certainty === 'confirmed') {
          for (const sec of uf.ephemeralSecrets) {
            recordEphemeralSecret(ephemeralSecrets, sec);
          }
          markReview(
            'MANUAL_OVERRIDE_UNMASKED',
            `Manual override left confirmed ${uf.categoryLabel} URL component unmasked at ${nodePath}`
          );
          detections.push({
            id: detId,
            nodeId,
            nodePath,
            fieldName,
            category: uf.category,
            categoryLabel: uf.categoryLabel,
            certainty: uf.certainty,
            ruleName: uf.ruleName,
            validationNote: uf.validationNote,
            patternConfidence: uf.patternConfidence,
            tokenLength: uf.tokenLength,
            start: uf.start,
            end: uf.end,
            isSemanticProtected: false,
            policyEnabled: decision.policyEnabled,
            redacted: false,
            redactionAction: 'blocked_review',
            redactionStatusLabel: 'Review Required (Manual Override Unmasked)',
            verifiedRedaction: false,
            contextSource: 'url',
            ...(isNodeIdRedacted ? { isNodeIdRedacted: true } : {}),
            ...(extraKeyRedacted ? { extraKeyRedacted: true } : {}),
          });
        } else if (decision.requiresReview) {
          markReview('UNMASKED_UNCERTAIN', 'Unmasked uncertain URL detection requires manual review');
          detections.push({
            id: detId,
            nodeId,
            nodePath,
            fieldName,
            category: uf.category,
            categoryLabel: uf.categoryLabel,
            certainty: uf.certainty,
            ruleName: uf.ruleName,
            validationNote: uf.validationNote,
            patternConfidence: uf.patternConfidence,
            tokenLength: uf.tokenLength,
            start: uf.start,
            end: uf.end,
            isSemanticProtected: false,
            policyEnabled: decision.policyEnabled,
            redacted: false,
            redactionAction: 'blocked_review',
            redactionStatusLabel: decision.reason,
            verifiedRedaction: false,
            contextSource: 'url',
            ...(isNodeIdRedacted ? { isNodeIdRedacted: true } : {}),
            ...(extraKeyRedacted ? { extraKeyRedacted: true } : {}),
          });
        } else {
          detections.push({
            id: detId,
            nodeId,
            nodePath,
            fieldName,
            category: uf.category,
            categoryLabel: uf.categoryLabel,
            certainty: uf.certainty,
            ruleName: uf.ruleName,
            validationNote: uf.validationNote,
            patternConfidence: uf.patternConfidence,
            tokenLength: uf.tokenLength,
            start: uf.start,
            end: uf.end,
            isSemanticProtected: false,
            policyEnabled: decision.policyEnabled,
            redacted: false,
            redactionAction: 'skipped_policy',
            redactionStatusLabel: 'Skipped (Policy Disabled)',
            verifiedRedaction: false,
            contextSource: 'url',
            ...(isNodeIdRedacted ? { isNodeIdRedacted: true } : {}),
            ...(extraKeyRedacted ? { extraKeyRedacted: true } : {}),
          });
        }
      }

      // 2. Standard pure text-span detection (skipping spans already claimed by URL findings)
      const spans = detectSensitiveTextSpans(text, { contextHint });
      for (const sp of spans) {
        const coveredByUrl = urlOut.findings.some(
          (uf) => sp.start < uf.end && sp.end > uf.start
        );
        if (coveredByUrl) continue;

        const detId = nextDetId();
        const rawMatch = text.slice(sp.start, sp.end);
        const decision = evaluatePolicyDecision(sp.category, sp.certainty, policy);
        const hasOverride = Object.prototype.hasOwnProperty.call(itemOverrides, detId);
        const shouldRedact = hasOverride ? itemOverrides[detId] : decision.shouldRedact;

        if (isStructuralIdentifier && (shouldRedact || decision.requiresReview || sp.certainty === 'confirmed')) {
          recordEphemeralSecret(ephemeralSecrets, rawMatch);
          recordEphemeralSecret(ephemeralSecrets, text);
          markReview(
            structuralFailureCode,
            `Sensitive data detected inside structural field "${fieldName}" at ${nodePath}`
          );
          detections.push({
            id: detId,
            nodeId,
            nodePath,
            fieldName,
            category: sp.category,
            categoryLabel: sp.categoryLabel,
            certainty: sp.certainty,
            ruleName: sp.ruleName,
            validationNote: sp.validationNote,
            patternConfidence: sp.patternConfidence,
            tokenLength: sp.tokenLength,
            start: sp.start,
            end: sp.end,
            isSemanticProtected: false,
            policyEnabled: decision.policyEnabled,
            redacted: false,
            redactionAction: 'blocked_review',
            redactionStatusLabel: structuralReasonLabel,
            verifiedRedaction: false,
            contextSource,
            ...(isNodeIdRedacted ? { isNodeIdRedacted: true } : {}),
            ...(extraKeyRedacted ? { extraKeyRedacted: true } : {}),
          });
          continue;
        }

        if (shouldRedact) {
          const placeholder = getPlaceholderForCategory(sp.category, sp.certainty);
          replacements.push({ start: sp.start, end: sp.end, replacement: placeholder });
          recordEphemeralSecret(ephemeralSecrets, rawMatch);
          detections.push({
            id: detId,
            nodeId,
            nodePath,
            fieldName,
            category: sp.category,
            categoryLabel: sp.categoryLabel,
            certainty: sp.certainty,
            ruleName: sp.ruleName,
            validationNote: sp.validationNote,
            patternConfidence: sp.patternConfidence,
            tokenLength: sp.tokenLength,
            start: sp.start,
            end: sp.end,
            isSemanticProtected: false,
            policyEnabled: decision.policyEnabled,
            redacted: true,
            redactionAction: 'replaced_span',
            redactionStatusLabel:
              sp.certainty === 'uncertain'
                ? 'Redacted (Uncertain Auto-Mask)'
                : 'Redacted (Placeholder)',
            verifiedRedaction: true,
            contextSource,
            ...(isNodeIdRedacted ? { isNodeIdRedacted: true } : {}),
            ...(extraKeyRedacted ? { extraKeyRedacted: true } : {}),
          });
        } else if (hasOverride && itemOverrides[detId] === false && sp.certainty === 'confirmed') {
          recordEphemeralSecret(ephemeralSecrets, rawMatch);
          markReview(
            'MANUAL_OVERRIDE_UNMASKED',
            `Manual override left confirmed ${sp.categoryLabel} detection unmasked at ${nodePath}`
          );
          detections.push({
            id: detId,
            nodeId,
            nodePath,
            fieldName,
            category: sp.category,
            categoryLabel: sp.categoryLabel,
            certainty: sp.certainty,
            ruleName: sp.ruleName,
            validationNote: sp.validationNote,
            patternConfidence: sp.patternConfidence,
            tokenLength: sp.tokenLength,
            start: sp.start,
            end: sp.end,
            isSemanticProtected: false,
            policyEnabled: decision.policyEnabled,
            redacted: false,
            redactionAction: 'blocked_review',
            redactionStatusLabel: 'Review Required (Manual Override Unmasked)',
            verifiedRedaction: false,
            contextSource,
            ...(isNodeIdRedacted ? { isNodeIdRedacted: true } : {}),
            ...(extraKeyRedacted ? { extraKeyRedacted: true } : {}),
          });
        } else if (decision.requiresReview) {
          markReview('UNMASKED_UNCERTAIN', 'Unmasked uncertain detection requires manual review');
          detections.push({
            id: detId,
            nodeId,
            nodePath,
            fieldName,
            category: sp.category,
            categoryLabel: sp.categoryLabel,
            certainty: sp.certainty,
            ruleName: sp.ruleName,
            validationNote: sp.validationNote,
            patternConfidence: sp.patternConfidence,
            tokenLength: sp.tokenLength,
            start: sp.start,
            end: sp.end,
            isSemanticProtected: false,
            policyEnabled: decision.policyEnabled,
            redacted: false,
            redactionAction: 'blocked_review',
            redactionStatusLabel: decision.reason,
            verifiedRedaction: false,
            contextSource,
            ...(isNodeIdRedacted ? { isNodeIdRedacted: true } : {}),
            ...(extraKeyRedacted ? { extraKeyRedacted: true } : {}),
          });
        } else {
          detections.push({
            id: detId,
            nodeId,
            nodePath,
            fieldName,
            category: sp.category,
            categoryLabel: sp.categoryLabel,
            certainty: sp.certainty,
            ruleName: sp.ruleName,
            validationNote: sp.validationNote,
            patternConfidence: sp.patternConfidence,
            tokenLength: sp.tokenLength,
            start: sp.start,
            end: sp.end,
            isSemanticProtected: false,
            policyEnabled: decision.policyEnabled,
            redacted: false,
            redactionAction: 'skipped_policy',
            redactionStatusLabel: 'Skipped (Policy Disabled)',
            verifiedRedaction: false,
            contextSource,
            ...(isNodeIdRedacted ? { isNodeIdRedacted: true } : {}),
            ...(extraKeyRedacted ? { extraKeyRedacted: true } : {}),
          });
        }
      }

      return applyReplacements(text, replacements);
    }

    function sanitizeNode(
      node: NormalizedAccessibilityNode,
      nodePath: string
    ): NormalizedAccessibilityNode {
      nodesScanned += 1;
      const { contextHint, contextSource } = resolveNodeContext(node, relIndex);
      const sem = getSemanticProtectionInfo(node);

      // Determine BEFORE creating any metadata record whether node.id contains sensitive data
      const isNodeIdSensitive = valueContainsSensitivePattern(node.id);
      const safeNodeId = isNodeIdSensitive ? `[REDACTED_NODE_ID:${nodePath}]` : node.id;
      if (isNodeIdSensitive) {
        recordEphemeralSecret(ephemeralSecrets, node.id);
      }

      // Check strict unknownFields & normalizer conflict markers (never forward unknownFields verbatim)
      if (node.unknownFields && Object.keys(node.unknownFields).length > 0) {
        let hasRegularUnknown = false;
        for (const [uk, uv] of Object.entries(node.unknownFields)) {
          if (uk.startsWith(ALIAS_CONFLICT_PREFIX)) {
            if (uk === `${ALIAS_CONFLICT_PREFIX}states__`) {
              markReview(
                'INVALID_STATES',
                `Node at ${nodePath} contains unexpected or invalid states properties`
              );
            } else if (uk === `${ALIAS_CONFLICT_PREFIX}bounds__`) {
              markReview(
                'INVALID_BOUNDS',
                `Node at ${nodePath} contains conflicting or invalid bounds`
              );
            } else if (
              (uk === `${ALIAS_CONFLICT_PREFIX}inputType__` ||
                uk === `${ALIAS_CONFLICT_PREFIX}autocomplete__` ||
                uk === `${ALIAS_CONFLICT_PREFIX}attributes__` ||
                uk === `${ALIAS_CONFLICT_PREFIX}extra__`) &&
              uv !== 'conflicting_alias_present'
            ) {
              markReview(
                'INVALID_ATTRIBUTE',
                `Node at ${nodePath} contains an invalid or unallowlisted attribute`
              );
            } else {
              markReview(
                'SHADOWED_ALIAS_CONFLICT',
                `Node at ${nodePath} contains shadowed or conflicting field aliases`
              );
            }
          } else {
            hasRegularUnknown = true;
          }
        }
        if (hasRegularUnknown && strictUnknownFields) {
          markReview(
            'UNINSPECTABLE_UNKNOWN_FIELDS',
            `Node at ${nodePath} contains unclassified unknownFields that cannot be safely exported in strict mode`
          );
        }
      }

      // Inspect structural identifiers without mutating them (and never leaking raw sensitive IDs in metadata)
      sanitizeTextField({
        text: node.id,
        nodeId: safeNodeId,
        nodePath,
        fieldName: 'id',
        contextHint: '',
        contextSource: 'self',
        treatAsUrl: looksLikeUrl(node.id),
        isStructuralIdentifier: true,
        structuralFailureCode: 'SENSITIVE_STRUCTURAL_IDENTIFIER',
        structuralReasonLabel: 'Review Required (Structural Identifier)',
        isNodeIdRedacted: isNodeIdSensitive,
      });

      if (typeof node.rawRole === 'string' && node.rawRole.length > 0) {
        sanitizeTextField({
          text: node.rawRole,
          nodeId: safeNodeId,
          nodePath,
          fieldName: 'rawRole',
          contextHint: '',
          contextSource: 'self',
          treatAsUrl: looksLikeUrl(node.rawRole),
          isStructuralIdentifier: true,
          structuralFailureCode: 'SENSITIVE_STRUCTURAL_IDENTIFIER',
          structuralReasonLabel: 'Review Required (Structural Identifier)',
          isNodeIdRedacted: isNodeIdSensitive,
        });
      }

      const out: NormalizedAccessibilityNode = {
        id: node.id,
        role: node.role,
      };

      if (node.rawRole !== undefined) out.rawRole = node.rawRole;

      if (node.name !== undefined) {
        out.name =
          node.name === null
            ? null
            : sanitizeTextField({
                text: node.name,
                nodeId: safeNodeId,
                nodePath,
                fieldName: 'name',
                contextHint,
                contextSource,
                treatAsUrl: false,
                isNodeIdRedacted: isNodeIdSensitive,
              });
      }

      if (node.value !== undefined) {
        if (node.value === null) {
          out.value = null;
        } else if (sem.isProtected && node.value.length > 0) {
          fieldsScanned += 1;
          contentFieldsScanned += 1;
          const detId = nextDetId();
          const hasOverride = Object.prototype.hasOwnProperty.call(itemOverrides, detId);
          const attemptBypass = hasOverride && itemOverrides[detId] === false;

          if (sem.isMandatory && attemptBypass) {
            markReview(
              'SEMANTIC_BYPASS_BLOCKED',
              `Manual override cannot bypass mandatory protection on control at ${nodePath}`
            );
          }

          if (sem.isMandatory || evaluatePolicyDecision(sem.category, 'confirmed', policy, { isSemanticProtected: false }).shouldRedact) {
            recordEphemeralSecret(ephemeralSecrets, node.value, true);
            if (sem.isMandatory && node.value.trim().length > 0 && node.value.trim().length < 4) {
              mandatoryShortSecrets.add(node.value.trim());
            }
            out.value = REDACTED_PLACEHOLDERS.protected_field;
            detections.push({
              id: detId,
              nodeId: safeNodeId,
              nodePath,
              fieldName: 'value',
              category: sem.category,
              categoryLabel: CATEGORY_LABELS[sem.category],
              certainty: 'confirmed',
              ruleName: sem.isMandatory
                ? 'Mandatory Semantic Secret Control'
                : 'Semantic Financial Control',
              validationNote: sem.reason ?? 'Control metadata indicates sensitive value',
              patternConfidence: 100,
              // Do not leak length of semantic secret values
              tokenLength: null,
              isSemanticProtected: sem.isMandatory,
              policyEnabled: true,
              redacted: true,
              redactionAction: 'replaced_full_field',
              redactionStatusLabel: sem.isMandatory
                ? 'Redacted (Mandatory Protected Field)'
                : 'Redacted (Semantic Financial Field)',
              verifiedRedaction: true,
              contextSource: 'self',
              ...(isNodeIdSensitive ? { isNodeIdRedacted: true } : {}),
            });
          } else {
            out.value = sanitizeTextField({
              text: node.value,
              nodeId: safeNodeId,
              nodePath,
              fieldName: 'value',
              contextHint,
              contextSource,
              treatAsUrl: false,
              isNodeIdRedacted: isNodeIdSensitive,
            });
          }
        } else {
          out.value = sanitizeTextField({
            text: node.value,
            nodeId: safeNodeId,
            nodePath,
            fieldName: 'value',
            contextHint,
            contextSource,
            treatAsUrl: false,
            isNodeIdRedacted: isNodeIdSensitive,
          });
        }
      }

      if (node.description !== undefined) {
        out.description =
          node.description === null
            ? null
            : sanitizeTextField({
                text: node.description,
                nodeId: safeNodeId,
                nodePath,
                fieldName: 'description',
                contextHint,
                contextSource,
                treatAsUrl: false,
                isNodeIdRedacted: isNodeIdSensitive,
              });
      }

      if (node.placeholder !== undefined) {
        out.placeholder =
          node.placeholder === null
            ? null
            : sanitizeTextField({
                text: node.placeholder,
                nodeId: safeNodeId,
                nodePath,
                fieldName: 'placeholder',
                contextHint,
                contextSource,
                treatAsUrl: false,
                isNodeIdRedacted: isNodeIdSensitive,
              });
      }

      if (node.url !== undefined) {
        out.url =
          node.url === null
            ? null
            : sanitizeTextField({
                text: node.url,
                nodeId: safeNodeId,
                nodePath,
                fieldName: 'url',
                contextHint,
                contextSource: 'url',
                treatAsUrl: true,
                isNodeIdRedacted: isNodeIdSensitive,
              });
      }

      if (node.bounds !== undefined) {
        out.bounds = cloneBounds(node.bounds);
      }
      if (node.states !== undefined) {
        out.states = cloneStates(node.states);
      }
      if (node.relationships !== undefined) {
        const cleanRels = cloneRelationships(node.relationships);
        if (cleanRels) {
          for (const [relKey, relList] of Object.entries(cleanRels)) {
            if (!Array.isArray(relList)) continue;
            for (let i = 0; i < relList.length; i++) {
              const refId = relList[i];
              sanitizeTextField({
                text: refId,
                nodeId: safeNodeId,
                nodePath,
                fieldName: `relationships.${relKey}[${i}]`,
                contextHint: '',
                contextSource: 'self',
                treatAsUrl: looksLikeUrl(refId),
                isStructuralIdentifier: true,
                structuralFailureCode: 'SENSITIVE_RELATIONSHIP_ID',
                structuralReasonLabel: 'Review Required (Sensitive Relationship ID)',
                isNodeIdRedacted: isNodeIdSensitive,
              });
            }
          }
          out.relationships = cleanRels;
        }
      }

      if (node.attributes) {
        const cleanAttrs: NonNullable<NormalizedAccessibilityNode['attributes']> = {};
        if (node.attributes.inputType !== undefined) {
          if (typeof node.attributes.inputType === 'string' && isValidInputType(node.attributes.inputType)) {
            cleanAttrs.inputType = node.attributes.inputType.trim().toLowerCase();
          } else {
            if (typeof node.attributes.inputType === 'string') {
              recordEphemeralSecret(ephemeralSecrets, node.attributes.inputType);
              sanitizeTextField({
                text: node.attributes.inputType,
                nodeId: safeNodeId,
                nodePath,
                fieldName: 'attributes.inputType',
                contextHint: '',
                contextSource: 'self',
                treatAsUrl: looksLikeUrl(node.attributes.inputType),
                isStructuralIdentifier: true,
                structuralFailureCode: 'INVALID_ATTRIBUTE',
                structuralReasonLabel: 'Review Required (Unallowlisted inputType)',
                isNodeIdRedacted: isNodeIdSensitive,
              });
            }
            markReview(
              'INVALID_ATTRIBUTE',
              `Node at ${nodePath} contains an unallowlisted inputType token`
            );
          }
        }
        if (node.attributes.autocomplete !== undefined) {
          if (typeof node.attributes.autocomplete === 'string' && isValidAutocomplete(node.attributes.autocomplete)) {
            cleanAttrs.autocomplete = node.attributes.autocomplete
              .trim()
              .toLowerCase()
              .split(/\s+/)
              .join(' ');
          } else {
            if (typeof node.attributes.autocomplete === 'string') {
              recordEphemeralSecret(ephemeralSecrets, node.attributes.autocomplete);
              sanitizeTextField({
                text: node.attributes.autocomplete,
                nodeId: safeNodeId,
                nodePath,
                fieldName: 'attributes.autocomplete',
                contextHint: '',
                contextSource: 'self',
                treatAsUrl: looksLikeUrl(node.attributes.autocomplete),
                isStructuralIdentifier: true,
                structuralFailureCode: 'INVALID_ATTRIBUTE',
                structuralReasonLabel: 'Review Required (Unallowlisted autocomplete)',
                isNodeIdRedacted: isNodeIdSensitive,
              });
            }
            markReview(
              'INVALID_ATTRIBUTE',
              `Node at ${nodePath} contains an unallowlisted autocomplete token`
            );
          }
        }
        if (node.attributes.tagName !== undefined) {
          cleanAttrs.tagName = sanitizeTextField({
            text: node.attributes.tagName,
            nodeId: safeNodeId,
            nodePath,
            fieldName: 'attributes.tagName',
            contextHint: '',
            contextSource: 'self',
            treatAsUrl: false,
            isNodeIdRedacted: isNodeIdSensitive,
          });
        }
        if (node.attributes.roleDescription !== undefined) {
          cleanAttrs.roleDescription = sanitizeTextField({
            text: node.attributes.roleDescription,
            nodeId: safeNodeId,
            nodePath,
            fieldName: 'attributes.roleDescription',
            contextHint,
            contextSource,
            treatAsUrl: false,
            isNodeIdRedacted: isNodeIdSensitive,
          });
        }
        if (node.attributes.className !== undefined) {
          cleanAttrs.className = sanitizeTextField({
            text: node.attributes.className,
            nodeId: safeNodeId,
            nodePath,
            fieldName: 'attributes.className',
            contextHint: '',
            contextSource: 'self',
            treatAsUrl: false,
            isNodeIdRedacted: isNodeIdSensitive,
          });
        }
        if (node.attributes.extra) {
          const cleanExtra: Record<string, string | number | boolean | null> = {};
          for (const [k, v] of Object.entries(node.attributes.extra)) {
            const keyIsSensitive = valueContainsSensitivePattern(k);
            const safeFieldName = keyIsSensitive
              ? 'attributes.extra[redacted_key]'
              : `attributes.extra.${k}`;

            if (keyIsSensitive) {
              recordEphemeralSecret(ephemeralSecrets, k);
              sanitizeTextField({
                text: k,
                nodeId: safeNodeId,
                nodePath,
                fieldName: safeFieldName,
                contextHint: '',
                contextSource: 'self',
                treatAsUrl: looksLikeUrl(k),
                isStructuralIdentifier: true,
                structuralFailureCode: 'SENSITIVE_EXTRA_KEY',
                structuralReasonLabel: 'Review Required (Sensitive Attribute Key)',
                isNodeIdRedacted: isNodeIdSensitive,
                extraKeyRedacted: true,
              });
              markReview(
                'SENSITIVE_EXTRA_KEY',
                `Sensitive data detected inside attributes.extra key at ${nodePath}`
              );
            }

            if (typeof v === 'string') {
              const sanitizedVal = sanitizeTextField({
                text: v,
                nodeId: safeNodeId,
                nodePath,
                fieldName: safeFieldName,
                contextHint: `${k} ${contextHint}`,
                contextSource,
                treatAsUrl: looksLikeUrl(v),
                isNodeIdRedacted: isNodeIdSensitive,
                extraKeyRedacted: keyIsSensitive,
              });
              if (!keyIsSensitive) {
                cleanExtra[k] = sanitizedVal;
              }
            } else if (typeof v === 'number' && Number.isFinite(v)) {
              const asStr = String(v);
              if (asStr.length >= 8) {
                const sanitizedNum = sanitizeTextField({
                  text: asStr,
                  nodeId: safeNodeId,
                  nodePath,
                  fieldName: safeFieldName,
                  contextHint: `${k} ${contextHint}`,
                  contextSource,
                  treatAsUrl: false,
                  isNodeIdRedacted: isNodeIdSensitive,
                  extraKeyRedacted: keyIsSensitive,
                });
                if (!keyIsSensitive) {
                  cleanExtra[k] = sanitizedNum === asStr ? v : sanitizedNum;
                }
              } else {
                fieldsScanned += 1;
                contentFieldsScanned += 1;
                if (!keyIsSensitive) {
                  cleanExtra[k] = v;
                }
              }
            } else if (!keyIsSensitive) {
              cleanExtra[k] = v;
            }
          }
          if (Object.keys(cleanExtra).length > 0) {
            cleanAttrs.extra = cleanExtra;
          }
        }
        if (Object.keys(cleanAttrs).length > 0) {
          out.attributes = cleanAttrs;
        }
      }

      if (Array.isArray(node.children)) {
        out.children = node.children.map((child, idx) =>
          sanitizeNode(child, `${nodePath}.children[${idx}]`)
        );
      }

      return out;
    }

    const sanitizedTree = sanitizeNode(input.root, 'root');

    if (nodesScanned === 0 || (detections.length === 0 && contentFieldsScanned === 0)) {
      return buildBlockedResult(
        'INSUFFICIENT_COVERAGE',
        'No inspectable accessibility text or control fields were found. Export is blocked.',
        'NO_INSPECTABLE_FIELDS',
        startMs,
        { nodesScanned, fieldsScanned, detections }
      );
    }

    if (reviewRequired) {
      return buildBlockedResult(
        'REVIEW_REQUIRED',
        `Export blocked pending manual review: ${reviewReasons.join('; ')}.`,
        reviewReasonCode ?? 'UNMASKED_UNCERTAIN',
        startMs,
        { nodesScanned, fieldsScanned, detections }
      );
    }

    const redactedCount = detections.filter((d) => d.redacted && d.verifiedRedaction).length;
    const verificationNote =
      redactedCount > 0
        ? `Accessibility verification completed successfully: ${redactedCount} sensitive item${redactedCount === 1 ? '' : 's'} redacted across ${nodesScanned} nodes.`
        : `Accessibility verification completed successfully: ${nodesScanned} nodes inspected (0 items required redaction under current policy).`;

    // Refinement 4: Strong post-redaction verification pass
    const verifyOut = verifySanitizedAccessibilityTree({
      originalSnapshot,
      sanitizedTree,
      policy,
      ephemeralSecrets,
      mandatoryShortSecrets,
      detections,
      verificationNote,
    });

    if (!verifyOut.ok) {
      const failStatus =
        verifyOut.failureReasonCode === 'ECHOED_SHORT_SECRET'
          ? 'REVIEW_REQUIRED'
          : 'FAILED';
      return buildBlockedResult(
        failStatus,
        verifyOut.reason ?? 'Post-redaction verification failed; export is blocked.',
        verifyOut.failureReasonCode ?? 'VERIFICATION_FAILED',
        startMs,
        { nodesScanned, fieldsScanned, detections }
      );
    }

    const confirmedDetections = detections.filter((d) => d.certainty === 'confirmed');
    const uncertainDetections = detections.filter((d) => d.certainty === 'uncertain');
    const categoriesDetected = Array.from(
      new Set(detections.map((d) => d.category))
    ) as SensitiveCategory[];

    return {
      status: 'completed',
      verificationStatus: 'VERIFIED',
      verified: true,
      exportable: true,
      verificationNote,
      durationMs: Math.max(0, Math.round(nowMs() - startMs)),
      nodesScanned,
      fieldsScanned,
      detections,
      confirmedDetections,
      uncertainDetections,
      redactedCount,
      categoriesDetected,
      sanitizedTree,
    };
  } catch (err) {
    const message =
      err instanceof Error ? err.message : 'Unexpected accessibility engine failure.';
    return buildBlockedResult('FAILED', message, 'UNEXPECTED_ERROR', startMs);
  }
}

/**
 * Convenience entry point for raw/unnormalized agent accessibility JSON payloads.
 * Normalizes field aliases before executing the fail-closed sanitization pipeline.
 */
export function sanitizeRawAccessibilityTree(
  rawInput: unknown,
  policy: PrivacyPolicyConfig = DEFAULT_PRIVACY_POLICY,
  options: AccessibilityEngineOptions = {}
): AccessibilityProcessingResult {
  const startMs = nowMs();
  try {
    const normalized = normalizeAccessibilityTree(rawInput, {
      maxDepth: options.maxDepth ?? DEFAULT_ACCESSIBILITY_LIMITS.maxDepth,
      maxNodes: options.maxNodes ?? DEFAULT_ACCESSIBILITY_LIMITS.maxNodes,
    });
    return sanitizeAccessibilityTree(normalized, policy, options);
  } catch (err) {
    const message =
      err instanceof Error ? err.message : 'Failed to normalize accessibility tree input.';
    const code: AccessibilityFailureReasonCode = message.startsWith('MAX_DEPTH_EXCEEDED:')
      ? 'MAX_DEPTH_EXCEEDED'
      : message.startsWith('MAX_NODES_EXCEEDED:')
        ? 'MAX_NODES_EXCEEDED'
        : message.startsWith('CIRCULAR_REFERENCE:') || /circular/i.test(message)
          ? 'CIRCULAR_REFERENCE'
          : 'INVALID_SCHEMA';
    return buildBlockedResult('FAILED', message, code, startMs);
  }
}
