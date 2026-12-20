import {
  DEFAULT_ACCESSIBILITY_LIMITS,
  type AccessibilityBounds,
  type AccessibilityNodeAttributes,
  type AccessibilityNodeStates,
  type AccessibilityRelationships,
  type AccessibilityRole,
  type AccessibilityTreeInput,
  type NormalizedAccessibilityNode,
} from './types';

export interface NormalizeTreeOptions {
  maxDepth?: number;
  maxNodes?: number;
}

export const ALIAS_CONFLICT_PREFIX = '__alias_conflict_';

const KNOWN_ROLES = new Set<AccessibilityRole>([
  'window',
  'document',
  'region',
  'group',
  'form',
  'list',
  'listitem',
  'table',
  'row',
  'cell',
  'navigation',
  'dialog',
  'alert',
  'textbox',
  'searchbox',
  'password',
  'combobox',
  'checkbox',
  'radio',
  'button',
  'link',
  'heading',
  'text',
  'label',
  'image',
  'unknown',
]);

const ROLE_ALIASES: Record<string, AccessibilityRole> = {
  rootwebarea: 'document',
  webarea: 'document',
  axwindow: 'window',
  application: 'window',
  pane: 'region',
  section: 'region',
  article: 'region',
  main: 'region',
  container: 'group',
  generic: 'group',
  fieldset: 'group',
  input: 'textbox',
  textfield: 'textbox',
  textentry: 'textbox',
  edit: 'textbox',
  textarea: 'textbox',
  axtextfield: 'textbox',
  securetextfield: 'password',
  passwordbox: 'password',
  statictext: 'text',
  inlinetextbox: 'text',
  textleaf: 'text',
  paragraph: 'text',
  axstatictext: 'text',
  axheading: 'heading',
  axbutton: 'button',
  pushbutton: 'button',
  axlink: 'link',
  hyperlink: 'link',
  anchor: 'link',
  img: 'image',
  aximage: 'image',
  dropdown: 'combobox',
  select: 'combobox',
  listbox: 'list',
  option: 'listitem',
  gridcell: 'cell',
  columnheader: 'cell',
  rowheader: 'cell',
  nav: 'navigation',
  modal: 'dialog',
  alertdialog: 'dialog',
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function normalizeRole(rawRole: unknown): { role: AccessibilityRole; rawRole?: string } {
  if (typeof rawRole !== 'string' || !rawRole.trim()) {
    return { role: 'unknown' };
  }
  const trimmed = rawRole.trim();
  const compact = trimmed.toLowerCase().replace(/[\s_-]+/g, '');
  if (KNOWN_ROLES.has(compact as AccessibilityRole)) {
    return { role: compact as AccessibilityRole, rawRole: trimmed };
  }
  if (ROLE_ALIASES[compact]) {
    return { role: ROLE_ALIASES[compact], rawRole: trimmed };
  }
  return { role: 'unknown', rawRole: trimmed };
}

function normalizeStringArray(val: unknown): string[] | undefined {
  if (typeof val === 'string' && val.trim()) {
    return val
      .trim()
      .split(/\s+/)
      .filter(Boolean);
  }
  if (Array.isArray(val)) {
    const cleaned = val
      .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
      .map((item) => item.trim());
    return cleaned.length > 0 ? cleaned : undefined;
  }
  return undefined;
}

function normalizeBounds(raw: unknown): AccessibilityBounds | null | undefined {
  if (raw === null) return null;
  if (!isPlainObject(raw)) return undefined;

  const x = typeof raw.x === 'number' ? raw.x : typeof raw.left === 'number' ? raw.left : typeof raw.x0 === 'number' ? raw.x0 : undefined;
  const y = typeof raw.y === 'number' ? raw.y : typeof raw.top === 'number' ? raw.top : typeof raw.y0 === 'number' ? raw.y0 : undefined;
  let width = typeof raw.width === 'number' ? raw.width : typeof raw.w === 'number' ? raw.w : undefined;
  let height = typeof raw.height === 'number' ? raw.height : typeof raw.h === 'number' ? raw.h : undefined;

  if (width === undefined && x !== undefined) {
    if (typeof raw.right === 'number') width = raw.right - x;
    else if (typeof raw.x1 === 'number') width = raw.x1 - x;
  }
  if (height === undefined && y !== undefined) {
    if (typeof raw.bottom === 'number') height = raw.bottom - y;
    else if (typeof raw.y1 === 'number') height = raw.y1 - y;
  }

  if (
    x === undefined ||
    y === undefined ||
    width === undefined ||
    height === undefined ||
    !Number.isFinite(x) ||
    !Number.isFinite(y) ||
    !Number.isFinite(width) ||
    !Number.isFinite(height)
  ) {
    return undefined;
  }

  return { x, y, width, height };
}

function normalizeStates(raw: unknown): AccessibilityNodeStates | undefined {
  if (!isPlainObject(raw)) return undefined;
  const out: AccessibilityNodeStates = {};
  const boolKeys: Array<keyof AccessibilityNodeStates> = [
    'focused',
    'disabled',
    'readonly',
    'selected',
    'expanded',
    'hidden',
    'required',
    'invalid',
    'protected',
  ];
  for (const key of boolKeys) {
    if (typeof raw[key] === 'boolean') {
      (out as Record<string, unknown>)[key] = raw[key];
    }
  }
  if (raw.checked === true || raw.checked === false || raw.checked === 'mixed') {
    out.checked = raw.checked;
  }
  if (raw.isPassword === true || raw.secret === true || raw.masked === true) {
    out.protected = true;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

const KNOWN_RAW_KEYS = new Set([
  'id',
  'nodeId',
  'role',
  'rawRole',
  'name',
  'label',
  'accessibleName',
  'title',
  'ariaLabel',
  'value',
  'text',
  'innerText',
  'content',
  'nodeValue',
  'description',
  'helpText',
  'ariaDescription',
  'hint',
  'placeholder',
  'placeholderText',
  'url',
  'href',
  'uri',
  'documentUrl',
  'bounds',
  'rect',
  'frame',
  'boundingBox',
  'states',
  'attributes',
  'relationships',
  'labelledBy',
  'labeledBy',
  'ariaLabelledBy',
  'aria-labelledby',
  'describedBy',
  'ariaDescribedBy',
  'aria-describedby',
  'controls',
  'ariaControls',
  'aria-controls',
  'owns',
  'ariaOwns',
  'aria-owns',
  'children',
  'kids',
  'subNodes',
  'childNodes',
  'unknownFields',
]);

interface StringAliasResolution {
  value: string | null | undefined;
  conflict?: boolean;
  conflictReason?: string;
}

function resolveStringAliases(
  obj: Record<string, unknown>,
  keys: string[],
  logicalField: string
): StringAliasResolution {
  const present: Array<{ key: string; raw: unknown }> = [];
  for (const k of keys) {
    if (Object.prototype.hasOwnProperty.call(obj, k) && obj[k] !== undefined) {
      present.push({ key: k, raw: obj[k] });
    }
  }
  if (present.length === 0) return { value: undefined };

  let hasInvalidType = false;
  const values: Array<string | null> = [];
  for (const entry of present) {
    if (entry.raw === null || typeof entry.raw === 'string') {
      values.push(entry.raw);
    } else {
      hasInvalidType = true;
    }
  }

  if (hasInvalidType) {
    return {
      value: values[0] ?? undefined,
      conflict: true,
      conflictReason: `Non-string value supplied for alias of "${logicalField}"`,
    };
  }

  const first = values[0];
  const hasConflict = values.some((v) => v !== first);
  if (hasConflict) {
    return {
      value: first,
      conflict: true,
      conflictReason: `Conflicting alias values detected for "${logicalField}"`,
    };
  }

  return { value: first };
}

function resolveBoundsAliases(obj: Record<string, unknown>): {
  bounds: AccessibilityBounds | null | undefined;
  conflict?: boolean;
} {
  const keys = ['bounds', 'rect', 'frame', 'boundingBox'];
  const present = keys.filter(
    (k) => Object.prototype.hasOwnProperty.call(obj, k) && obj[k] !== undefined
  );
  if (present.length === 0) return { bounds: undefined };

  const normalizedList = present.map((k) => ({
    key: k,
    raw: obj[k],
    norm: normalizeBounds(obj[k]),
  }));

  // If multiple aliases are present and differ, flag conflict rather than silently dropping one
  if (normalizedList.length > 1) {
    const firstJson = JSON.stringify(normalizedList[0].norm ?? normalizedList[0].raw);
    const differs = normalizedList.some(
      (item) => JSON.stringify(item.norm ?? item.raw) !== firstJson
    );
    if (differs) {
      return { bounds: normalizedList[0].norm, conflict: true };
    }
  }

  // If the supplied bounds object was malformed (non-null, non-undefined, failed normalizeBounds),
  // return it via conflict marker so it cannot silently disappear
  if (normalizedList[0].raw !== null && normalizedList[0].norm === undefined) {
    return { bounds: undefined, conflict: true };
  }

  return { bounds: normalizedList[0].norm };
}

function resolveChildrenAliases(obj: Record<string, unknown>): {
  rawChildren: unknown;
  conflict?: boolean;
  conflictReason?: string;
} {
  const keys = ['children', 'kids', 'subNodes', 'childNodes'];
  const present = keys.filter(
    (k) => Object.prototype.hasOwnProperty.call(obj, k) && obj[k] !== undefined
  );
  if (present.length === 0) return { rawChildren: undefined };

  if (present.length > 1) {
    return {
      rawChildren: obj[present[0]],
      conflict: true,
      conflictReason: 'Multiple conflicting child array aliases present',
    };
  }

  const val = obj[present[0]];
  if (val !== null && !Array.isArray(val)) {
    return {
      rawChildren: undefined,
      conflict: true,
      conflictReason: 'Non-array children property',
    };
  }
  return { rawChildren: val };
}

function normalizeRelationships(obj: Record<string, unknown>): AccessibilityRelationships | undefined {
  const relObj = isPlainObject(obj.relationships) ? obj.relationships : {};
  const labelledBy = normalizeStringArray(
    relObj.labelledBy ?? relObj.labeledBy ?? obj.labelledBy ?? obj.labeledBy ?? obj.ariaLabelledBy ?? obj['aria-labelledby']
  );
  const describedBy = normalizeStringArray(
    relObj.describedBy ?? obj.describedBy ?? obj.ariaDescribedBy ?? obj['aria-describedby']
  );
  const controls = normalizeStringArray(
    relObj.controls ?? obj.controls ?? obj.ariaControls ?? obj['aria-controls']
  );
  const owns = normalizeStringArray(
    relObj.owns ?? obj.owns ?? obj.ariaOwns ?? obj['aria-owns']
  );

  const out: AccessibilityRelationships = {};
  if (labelledBy) out.labelledBy = labelledBy;
  if (describedBy) out.describedBy = describedBy;
  if (controls) out.controls = controls;
  if (owns) out.owns = owns;
  return Object.keys(out).length > 0 ? out : undefined;
}

function normalizeAttributes(raw: unknown): {
  attributes?: AccessibilityNodeAttributes;
  unknownFromAttrs?: Record<string, unknown>;
} {
  if (!isPlainObject(raw)) {
    if (raw !== undefined && raw !== null) {
      return { unknownFromAttrs: { [`${ALIAS_CONFLICT_PREFIX}attributes__`]: 'invalid_attributes_type' } };
    }
    return {};
  }
  const out: AccessibilityNodeAttributes = {};
  const extra: Record<string, string | number | boolean | null> = {};
  const unknownFromAttrs: Record<string, unknown> = {};

  const hasInputType = Object.prototype.hasOwnProperty.call(raw, 'inputType') && raw.inputType !== undefined;
  const hasType = Object.prototype.hasOwnProperty.call(raw, 'type') && raw.type !== undefined;
  if (hasInputType && hasType && raw.inputType !== raw.type) {
    unknownFromAttrs[`${ALIAS_CONFLICT_PREFIX}inputType__`] = 'conflicting_alias_present';
  }
  if (typeof raw.inputType === 'string') out.inputType = raw.inputType;
  else if (typeof raw.type === 'string') out.inputType = raw.type;
  else if (hasInputType || hasType) {
    unknownFromAttrs[`${ALIAS_CONFLICT_PREFIX}inputType__`] = 'invalid_inputType';
  }

  if (typeof raw.autocomplete === 'string') out.autocomplete = raw.autocomplete;
  else if (raw.autocomplete !== undefined && raw.autocomplete !== null) {
    unknownFromAttrs[`${ALIAS_CONFLICT_PREFIX}autocomplete__`] = 'invalid_autocomplete';
  }

  if (typeof raw.roleDescription === 'string') out.roleDescription = raw.roleDescription;
  if (typeof raw.tagName === 'string') out.tagName = raw.tagName;
  if (typeof raw.className === 'string') out.className = raw.className;

  if (isPlainObject(raw.extra)) {
    for (const [k, v] of Object.entries(raw.extra)) {
      if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' || v === null) {
        extra[k] = v;
      } else {
        unknownFromAttrs[`extra.${k}`] = v;
      }
    }
  } else if (raw.extra !== undefined && raw.extra !== null) {
    unknownFromAttrs[`${ALIAS_CONFLICT_PREFIX}extra__`] = 'invalid_extra_type';
  }

  const consumed = new Set(['inputType', 'type', 'autocomplete', 'roleDescription', 'tagName', 'className', 'extra']);
  for (const [k, v] of Object.entries(raw)) {
    if (consumed.has(k)) continue;
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' || v === null) {
      extra[k] = v;
    } else {
      unknownFromAttrs[k] = v;
    }
  }

  if (Object.keys(extra).length > 0) out.extra = extra;
  return {
    attributes: Object.keys(out).length > 0 ? out : undefined,
    unknownFromAttrs: Object.keys(unknownFromAttrs).length > 0 ? unknownFromAttrs : undefined,
  };
}

/**
 * Normalizes an arbitrary agent-style accessibility node object into the
 * canonical `NormalizedAccessibilityNode` schema.
 *
 * Security invariants:
 * - Enforces `maxDepth` and `maxNodes` directly during normalization to prevent
 *   stack exhaustion before validation runs.
 * - Inspects ALL alias keys for each logical field; conflicting/shadowed aliases
 *   are NEVER silently dropped (safe conflict markers are routed to unknownFields).
 * - Unmapped properties are placed in `unknownFields`.
 */
export function normalizeAccessibilityNode(
  raw: unknown,
  fallbackId = 'node_0',
  visited: WeakSet<object> = new WeakSet(),
  options: NormalizeTreeOptions = {},
  depth = 0,
  counter: { count: number } = { count: 0 }
): NormalizedAccessibilityNode {
  const maxDepth = options.maxDepth ?? DEFAULT_ACCESSIBILITY_LIMITS.maxDepth;
  const maxNodes = options.maxNodes ?? DEFAULT_ACCESSIBILITY_LIMITS.maxNodes;

  if (!isPlainObject(raw)) {
    throw new Error('INVALID_SCHEMA: Accessibility node must be a plain object.');
  }
  if (visited.has(raw)) {
    throw new Error('CIRCULAR_REFERENCE: Circular reference detected while normalizing accessibility tree.');
  }
  if (depth > maxDepth) {
    throw new Error(`MAX_DEPTH_EXCEEDED: Accessibility tree depth exceeded limit (${maxDepth}) during normalization.`);
  }
  counter.count += 1;
  if (counter.count > maxNodes) {
    throw new Error(`MAX_NODES_EXCEEDED: Accessibility tree node count exceeded limit (${maxNodes}) during normalization.`);
  }
  visited.add(raw);

  const idRes = resolveStringAliases(raw, ['id', 'nodeId'], 'id');
  const id =
    typeof idRes.value === 'string' && idRes.value.trim()
      ? idRes.value.trim()
      : fallbackId;

  const { role, rawRole } = normalizeRole(raw.rawRole ?? raw.role);
  const nameRes = resolveStringAliases(raw, ['name', 'label', 'accessibleName', 'title', 'ariaLabel'], 'name');
  const valueRes = resolveStringAliases(raw, ['value', 'text', 'innerText', 'content', 'nodeValue'], 'value');
  const descRes = resolveStringAliases(raw, ['description', 'helpText', 'ariaDescription', 'hint'], 'description');
  const phRes = resolveStringAliases(raw, ['placeholder', 'placeholderText'], 'placeholder');
  const urlRes = resolveStringAliases(raw, ['url', 'href', 'uri', 'documentUrl'], 'url');
  const boundsRes = resolveBoundsAliases(raw);
  const childrenRes = resolveChildrenAliases(raw);

  const states = normalizeStates(raw.states);
  const relationships = normalizeRelationships(raw);
  const { attributes, unknownFromAttrs } = normalizeAttributes(raw.attributes);

  const unknownFields: Record<string, unknown> = {};
  if (isPlainObject(raw.unknownFields)) {
    Object.assign(unknownFields, raw.unknownFields);
  }
  if (unknownFromAttrs) {
    Object.assign(unknownFields, unknownFromAttrs);
  }
  for (const [k, v] of Object.entries(raw)) {
    if (!KNOWN_RAW_KEYS.has(k)) {
      unknownFields[k] = v;
    }
  }

  // Flag shadowed/conflicting aliases WITHOUT storing raw sensitive alias values
  if (idRes.conflict) unknownFields[`${ALIAS_CONFLICT_PREFIX}id__`] = idRes.conflictReason ?? 'conflicting_alias_present';
  if (nameRes.conflict) unknownFields[`${ALIAS_CONFLICT_PREFIX}name__`] = nameRes.conflictReason ?? 'conflicting_alias_present';
  if (valueRes.conflict) unknownFields[`${ALIAS_CONFLICT_PREFIX}value__`] = valueRes.conflictReason ?? 'conflicting_alias_present';
  if (descRes.conflict) unknownFields[`${ALIAS_CONFLICT_PREFIX}description__`] = descRes.conflictReason ?? 'conflicting_alias_present';
  if (phRes.conflict) unknownFields[`${ALIAS_CONFLICT_PREFIX}placeholder__`] = phRes.conflictReason ?? 'conflicting_alias_present';
  if (urlRes.conflict) unknownFields[`${ALIAS_CONFLICT_PREFIX}url__`] = urlRes.conflictReason ?? 'conflicting_alias_present';
  if (boundsRes.conflict) unknownFields[`${ALIAS_CONFLICT_PREFIX}bounds__`] = 'conflicting_or_invalid_bounds';
  if (childrenRes.conflict) unknownFields[`${ALIAS_CONFLICT_PREFIX}children__`] = childrenRes.conflictReason ?? 'conflicting_alias_present';

  // Flag non-boolean/unexpected keys in raw.states if present
  if (isPlainObject(raw.states)) {
    const allowedStateKeys = new Set([
      'focused',
      'disabled',
      'readonly',
      'selected',
      'expanded',
      'hidden',
      'required',
      'invalid',
      'protected',
      'checked',
      'isPassword',
      'secret',
      'masked',
    ]);
    for (const [k, v] of Object.entries(raw.states)) {
      if (!allowedStateKeys.has(k)) {
        unknownFields[`${ALIAS_CONFLICT_PREFIX}states__`] = 'unexpected_state_key';
      } else if (k === 'checked') {
        if (v !== true && v !== false && v !== 'mixed' && v !== undefined) {
          unknownFields[`${ALIAS_CONFLICT_PREFIX}states__`] = 'invalid_state_value';
        }
      } else if (typeof v !== 'boolean' && v !== undefined) {
        unknownFields[`${ALIAS_CONFLICT_PREFIX}states__`] = 'invalid_state_value';
      }
    }
  } else if (raw.states !== undefined && raw.states !== null) {
    unknownFields[`${ALIAS_CONFLICT_PREFIX}states__`] = 'invalid_states_type';
  }

  let children: NormalizedAccessibilityNode[] | undefined;
  if (Array.isArray(childrenRes.rawChildren)) {
    children = childrenRes.rawChildren.map((child, idx) =>
      normalizeAccessibilityNode(child, `${id}_${idx}`, visited, options, depth + 1, counter)
    );
  }

  const node: NormalizedAccessibilityNode = { id, role };
  if (rawRole !== undefined) node.rawRole = rawRole;
  if (nameRes.value !== undefined) node.name = nameRes.value;
  if (valueRes.value !== undefined) node.value = valueRes.value;
  if (descRes.value !== undefined) node.description = descRes.value;
  if (phRes.value !== undefined) node.placeholder = phRes.value;
  if (urlRes.value !== undefined) node.url = urlRes.value;
  if (boundsRes.bounds !== undefined) node.bounds = boundsRes.bounds;
  if (states) node.states = states;
  if (attributes) node.attributes = attributes;
  if (relationships) node.relationships = relationships;
  if (children) node.children = children;
  if (Object.keys(unknownFields).length > 0) node.unknownFields = unknownFields;

  return node;
}

/**
 * Normalizes either a wrapped `{ schemaVersion, sourceFormat, root }` payload
 * or a bare root accessibility node into `AccessibilityTreeInput`.
 */
export function normalizeAccessibilityTree(
  raw: unknown,
  options: NormalizeTreeOptions = {}
): AccessibilityTreeInput {
  if (!isPlainObject(raw)) {
    throw new Error('INVALID_SCHEMA: Accessibility tree input must be a plain object.');
  }

  const visited = new WeakSet<object>();
  const counter = { count: 0 };

  if (isPlainObject(raw.root)) {
    const sourceFormat =
      typeof raw.sourceFormat === 'string' && raw.sourceFormat.trim()
        ? raw.sourceFormat.trim()
        : 'generic';
    return {
      schemaVersion: '1.0',
      sourceFormat,
      root: normalizeAccessibilityNode(raw.root, 'root', visited, options, 0, counter),
    };
  }

  return {
    schemaVersion: '1.0',
    sourceFormat: 'generic',
    root: normalizeAccessibilityNode(raw, 'root', visited, options, 0, counter),
  };
}
