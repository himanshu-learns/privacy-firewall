import type {
  DetectionCertainty,
  SensitiveCategory,
  VerificationStatus,
} from '../types';

export type AccessibilityRole =
  | 'window'
  | 'document'
  | 'region'
  | 'group'
  | 'form'
  | 'list'
  | 'listitem'
  | 'table'
  | 'row'
  | 'cell'
  | 'navigation'
  | 'dialog'
  | 'alert'
  | 'textbox'
  | 'searchbox'
  | 'password'
  | 'combobox'
  | 'checkbox'
  | 'radio'
  | 'button'
  | 'link'
  | 'heading'
  | 'text'
  | 'label'
  | 'image'
  | 'unknown';

export interface AccessibilityBounds {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface AccessibilityNodeStates {
  focused?: boolean;
  disabled?: boolean;
  readonly?: boolean;
  checked?: boolean | 'mixed';
  selected?: boolean;
  expanded?: boolean;
  hidden?: boolean;
  required?: boolean;
  invalid?: boolean;
  /** True when the OS/agent marks the control as masked/secret (e.g., password field). */
  protected?: boolean;
}

export interface AccessibilityNodeAttributes {
  inputType?: string;
  autocomplete?: string;
  roleDescription?: string;
  tagName?: string;
  className?: string;
  /** Additional agent-specific key/value attributes (inspected conservatively). */
  extra?: Record<string, string | number | boolean | null>;
}

/**
 * Explicit cross-node accessibility relationships used for context resolution
 * without indiscriminately leaking sibling labels across unrelated nodes.
 */
export interface AccessibilityRelationships {
  labelledBy?: string[];
  describedBy?: string[];
  controls?: string[];
  owns?: string[];
}

export interface NormalizedAccessibilityNode {
  id: string;
  role: AccessibilityRole;
  rawRole?: string;
  name?: string | null;
  value?: string | null;
  description?: string | null;
  placeholder?: string | null;
  url?: string | null;
  bounds?: AccessibilityBounds | null;
  states?: AccessibilityNodeStates;
  attributes?: AccessibilityNodeAttributes;
  relationships?: AccessibilityRelationships;
  children?: NormalizedAccessibilityNode[];
  /** Non-standard metadata preserved by adapters for strict-mode verification. */
  unknownFields?: Record<string, unknown>;
}

export interface AccessibilityTreeInput {
  schemaVersion: '1.0';
  sourceFormat?: string;
  root: NormalizedAccessibilityNode;
}

export interface AccessibilityEngineLimits {
  maxDepth: number;
  maxNodes: number;
  maxFieldLength: number;
}

export const DEFAULT_ACCESSIBILITY_LIMITS: AccessibilityEngineLimits = {
  maxDepth: 128,
  maxNodes: 10_000,
  maxFieldLength: 100_000,
};

export interface AccessibilityEngineOptions {
  maxDepth?: number;
  maxNodes?: number;
  maxFieldLength?: number;
  /**
   * When true (default), non-primitive or uninspectable entries inside
   * `unknownFields` fail closed with REVIEW_REQUIRED and sanitizedTree = null.
   */
  strictUnknownFields?: boolean;
  /**
   * Optional per-detection manual override map keyed by detection ID.
   * Semantic password/OTP/CVV protections cannot be bypassed to unmasked.
   */
  itemOverrides?: Record<string, boolean>;
}

export type AccessibilityRedactionAction =
  | 'replaced_span'
  | 'replaced_full_field'
  | 'replaced_url_component'
  | 'blocked_review'
  | 'skipped_policy';

export type AccessibilityFailureReasonCode =
  | 'INVALID_SCHEMA'
  | 'EMPTY_TREE'
  | 'NO_INSPECTABLE_FIELDS'
  | 'CIRCULAR_REFERENCE'
  | 'MAX_DEPTH_EXCEEDED'
  | 'MAX_NODES_EXCEEDED'
  | 'MAX_FIELD_LENGTH_EXCEEDED'
  | 'UNINSPECTABLE_UNKNOWN_FIELDS'
  | 'SHADOWED_ALIAS_CONFLICT'
  | 'INVALID_ATTRIBUTE'
  | 'INVALID_STATES'
  | 'INVALID_BOUNDS'
  | 'DUPLICATE_NODE_ID'
  | 'SENSITIVE_RELATIONSHIP_ID'
  | 'SENSITIVE_EXTRA_KEY'
  | 'SENSITIVE_STRUCTURAL_IDENTIFIER'
  | 'SEMANTIC_BYPASS_BLOCKED'
  | 'MANUAL_OVERRIDE_UNMASKED'
  | 'ECHOED_SHORT_SECRET'
  | 'UNMASKED_UNCERTAIN'
  | 'VERIFICATION_FAILED'
  | 'UNEXPECTED_ERROR';

/**
 * Explicit allowlist of safe semantic HTML/ARIA input types.
 */
export const ALLOWED_INPUT_TYPES: ReadonlySet<string> = new Set([
  'text',
  'password',
  'email',
  'tel',
  'url',
  'search',
  'number',
  'date',
  'datetime-local',
  'month',
  'week',
  'time',
  'color',
  'checkbox',
  'radio',
  'range',
  'file',
  'hidden',
  'button',
  'submit',
  'reset',
  'image',
]);

/**
 * Explicit allowlist of standard WHATWG autocomplete tokens.
 */
export const ALLOWED_AUTOCOMPLETE_TOKENS: ReadonlySet<string> = new Set([
  'on',
  'off',
  'name',
  'honorific-prefix',
  'given-name',
  'additional-name',
  'family-name',
  'honorific-suffix',
  'nickname',
  'email',
  'username',
  'new-password',
  'current-password',
  'one-time-code',
  'organization-title',
  'organization',
  'street-address',
  'address-line1',
  'address-line2',
  'address-line3',
  'address-level1',
  'address-level2',
  'address-level3',
  'address-level4',
  'country',
  'country-name',
  'postal-code',
  'cc-name',
  'cc-given-name',
  'cc-additional-name',
  'cc-family-name',
  'cc-number',
  'cc-exp',
  'cc-exp-month',
  'cc-exp-year',
  'cc-csc',
  'cc-type',
  'transaction-currency',
  'transaction-amount',
  'language',
  'bday',
  'bday-day',
  'bday-month',
  'bday-year',
  'sex',
  'tel',
  'tel-country-code',
  'tel-national',
  'tel-area-code',
  'tel-local',
  'tel-extension',
  'impp',
  'url',
  'photo',
  'webauthn',
  'shipping',
  'billing',
  'home',
  'work',
  'mobile',
  'fax',
  'pager',
]);

export const ALLOWED_STATE_BOOLEAN_KEYS: ReadonlySet<string> = new Set([
  'focused',
  'disabled',
  'readonly',
  'selected',
  'expanded',
  'hidden',
  'required',
  'invalid',
  'protected',
]);

export const ALLOWED_BOUNDS_KEYS: ReadonlySet<string> = new Set([
  'x',
  'y',
  'width',
  'height',
]);

export const ALLOWED_RELATIONSHIP_KEYS: ReadonlySet<string> = new Set([
  'labelledBy',
  'describedBy',
  'controls',
  'owns',
]);

/**
 * Privacy-safe detection record. NEVER contains raw sensitive values,
 * matched substrings, decoded URL secrets, or surrounding text snippets.
 */
export interface AccessibilityDetectionRecord {
  id: string;
  nodeId: string;
  nodePath: string;
  fieldName: string;
  category: SensitiveCategory;
  categoryLabel: string;
  certainty: DetectionCertainty;
  ruleName: string;
  validationNote: string;
  patternConfidence: number;
  /** Null for semantic protected fields so secret length is not leaked. */
  tokenLength: number | null;
  start?: number;
  end?: number;
  isSemanticProtected: boolean;
  policyEnabled: boolean;
  redacted: boolean;
  redactionAction: AccessibilityRedactionAction;
  redactionStatusLabel: string;
  verifiedRedaction: boolean;
  contextSource?: 'self' | 'labelledBy' | 'describedBy' | 'controls' | 'owns' | 'url';
  /** True when the original nodeId was redacted in metadata because it contained sensitive content. */
  isNodeIdRedacted?: boolean;
  /** True when an attributes.extra key name was masked in metadata. */
  extraKeyRedacted?: boolean;
}

export interface AccessibilityProcessingResult {
  status: 'completed' | 'insufficient_coverage' | 'review_required' | 'failed';
  verificationStatus: VerificationStatus;
  verified: boolean;
  exportable: boolean;
  verificationNote: string;
  errorMessage?: string;
  failureReasonCode?: AccessibilityFailureReasonCode;
  durationMs: number;
  nodesScanned: number;
  fieldsScanned: number;
  detections: AccessibilityDetectionRecord[];
  confirmedDetections: AccessibilityDetectionRecord[];
  uncertainDetections: AccessibilityDetectionRecord[];
  redactedCount: number;
  categoriesDetected: SensitiveCategory[];
  /** Always null when verified === false (fail-closed; never falls back to original tree). */
  sanitizedTree: NormalizedAccessibilityNode | null;
}

export const REDACTED_PLACEHOLDERS = {
  email: '[REDACTED:EMAIL]',
  phone: '[REDACTED:PHONE]',
  bank_account: '[REDACTED:BANK_ACCOUNT]',
  payment_card: '[REDACTED:PAYMENT_CARD]',
  api_key: '[REDACTED:SECRET]',
  ip_address: '[REDACTED:IP_ADDRESS]',
  uncertain: '[REDACTED:UNCERTAIN]',
  protected_field: '[REDACTED:PROTECTED_FIELD]',
  url_credential: '[REDACTED:URL_CREDENTIAL]',
  url_param: '[REDACTED:URL_PARAM]',
  url_fragment: '[REDACTED:URL_FRAGMENT]',
} as const;

export const ALL_PLACEHOLDER_STRINGS: readonly string[] = Object.values(REDACTED_PLACEHOLDERS);

export function getPlaceholderForCategory(
  category: SensitiveCategory,
  certainty: DetectionCertainty
): string {
  if (certainty === 'uncertain' && category === 'bank_account') {
    return REDACTED_PLACEHOLDERS.uncertain;
  }
  return REDACTED_PLACEHOLDERS[category];
}
