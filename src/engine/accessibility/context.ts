import type { SensitiveCategory } from '../types';
import type { NormalizedAccessibilityNode } from './types';

export interface SemanticProtectionInfo {
  isProtected: boolean;
  isMandatory: boolean;
  category: SensitiveCategory;
  reason?: string;
}

const MANDATORY_AUTOCOMPLETE_TOKENS = new Set([
  'current-password',
  'new-password',
  'one-time-code',
  'cc-csc',
]);

const FINANCIAL_AUTOCOMPLETE_TOKENS = new Set([
  'cc-number',
  'cc-exp',
  'cc-exp-month',
  'cc-exp-year',
  'iban',
]);

const PROTECTED_RAW_ROLE_REGEX =
  /\b(?:password|passwordbox|securetextfield|securetext|passcode|pinfield|otp)\b/i;

/**
 * Identifies nodes whose semantic metadata marks them as secret/protected
 * controls (password fields, OTP inputs, CVV/CSC fields, OS protected states).
 * Mandatory protections cannot be silently bypassed by policy toggles.
 */
export function getSemanticProtectionInfo(
  node: NormalizedAccessibilityNode
): SemanticProtectionInfo {
  if (node.role === 'password') {
    return {
      isProtected: true,
      isMandatory: true,
      category: 'api_key',
      reason: 'Accessibility role is password',
    };
  }

  if (node.states?.protected === true) {
    return {
      isProtected: true,
      isMandatory: true,
      category: 'api_key',
      reason: 'Node state marks control as protected/masked',
    };
  }

  const inputType = node.attributes?.inputType?.trim().toLowerCase();
  if (inputType === 'password') {
    return {
      isProtected: true,
      isMandatory: true,
      category: 'api_key',
      reason: 'Input type attribute is password',
    };
  }

  if (node.rawRole && PROTECTED_RAW_ROLE_REGEX.test(node.rawRole)) {
    return {
      isProtected: true,
      isMandatory: true,
      category: 'api_key',
      reason: 'Raw accessibility role indicates a secret/password control',
    };
  }

  const autocomplete = node.attributes?.autocomplete?.trim().toLowerCase();
  if (autocomplete) {
    const tokens = autocomplete.split(/\s+/);
    for (const token of tokens) {
      if (MANDATORY_AUTOCOMPLETE_TOKENS.has(token)) {
        return {
          isProtected: true,
          isMandatory: true,
          category: token === 'cc-csc' ? 'payment_card' : 'api_key',
          reason: `Autocomplete hint indicates mandatory secret field (${token})`,
        };
      }
      if (FINANCIAL_AUTOCOMPLETE_TOKENS.has(token)) {
        return {
          isProtected: true,
          isMandatory: false,
          category: token === 'iban' ? 'bank_account' : 'payment_card',
          reason: `Autocomplete hint indicates financial field (${token})`,
        };
      }
    }
  }

  return {
    isProtected: false,
    isMandatory: false,
    category: 'api_key',
  };
}

export interface NodeContextEntry {
  node: NormalizedAccessibilityNode;
  nodePath: string;
  parentId: string | null;
}

export interface RelationshipIndex {
  byId: Map<string, NodeContextEntry>;
  /** Reverse map: targetId -> label/controller nodes referencing target via `controls` */
  controlledBy: Map<string, string[]>;
  /** Reverse map: targetId -> owner nodes referencing target via `owns` */
  ownedBy: Map<string, string[]>;
  /** Node IDs encountered more than once (ambiguous for relationship resolution). */
  duplicateIds: Set<string>;
  /** Safe structural node paths where duplicates occurred (never leaks raw IDs). */
  duplicatePaths: string[];
}

function pushReverse(map: Map<string, string[]>, targetId: string, sourceId: string): void {
  if (!targetId || !sourceId || targetId === sourceId) return;
  const existing = map.get(targetId);
  if (existing) {
    if (!existing.includes(sourceId)) existing.push(sourceId);
  } else {
    map.set(targetId, [sourceId]);
  }
}

/**
 * Indexes nodes by ID and builds reverse lookup tables strictly from explicit
 * `controls` and `owns` relationships. Never links unrelated siblings.
 * Records duplicate node IDs so ambiguous relationship lookups fail closed.
 */
export function buildRelationshipIndex(root: NormalizedAccessibilityNode): RelationshipIndex {
  const byId = new Map<string, NodeContextEntry>();
  const controlledBy = new Map<string, string[]>();
  const ownedBy = new Map<string, string[]>();
  const duplicateIds = new Set<string>();
  const duplicatePaths: string[] = [];
  const visited = new WeakSet<object>();

  function walk(node: NormalizedAccessibilityNode, nodePath: string, parentId: string | null): void {
    if (!node || typeof node !== 'object' || visited.has(node)) return;
    visited.add(node);

    if (typeof node.id === 'string' && node.id.length > 0) {
      if (byId.has(node.id)) {
        duplicateIds.add(node.id);
        duplicatePaths.push(nodePath);
      } else {
        byId.set(node.id, { node, nodePath, parentId });
      }
    }

    const rels = node.relationships;
    if (rels && typeof node.id === 'string' && node.id.length > 0) {
      if (Array.isArray(rels.controls)) {
        for (const targetId of rels.controls) {
          if (typeof targetId === 'string') pushReverse(controlledBy, targetId, node.id);
        }
      }
      if (Array.isArray(rels.owns)) {
        for (const targetId of rels.owns) {
          if (typeof targetId === 'string') pushReverse(ownedBy, targetId, node.id);
        }
      }
    }

    if (Array.isArray(node.children)) {
      for (let i = 0; i < node.children.length; i++) {
        const child = node.children[i];
        if (child && typeof child === 'object') {
          walk(child, `${nodePath}.children[${i}]`, node.id);
        }
      }
    }
  }

  walk(root, 'root', null);
  return { byId, controlledBy, ownedBy, duplicateIds, duplicatePaths };
}

function extractNodeLabelText(node: NormalizedAccessibilityNode): string[] {
  const parts: string[] = [];
  if (typeof node.name === 'string' && node.name.trim()) parts.push(node.name.trim());
  if (typeof node.description === 'string' && node.description.trim()) {
    parts.push(node.description.trim());
  }
  if (typeof node.placeholder === 'string' && node.placeholder.trim()) {
    parts.push(node.placeholder.trim());
  }
  if (typeof node.value === 'string' && node.value.trim() && (node.role === 'label' || node.role === 'heading' || node.role === 'text')) {
    parts.push(node.value.trim());
  }
  return parts;
}

export interface ResolvedNodeContext {
  contextHint: string;
  contextSource: 'self' | 'labelledBy' | 'describedBy' | 'controls' | 'owns';
}

/**
 * Resolves explicit contextual text for a node ONLY from:
 * 1. The node's own metadata (name, description, placeholder, autocomplete, inputType, roleDescription).
 * 2. Nodes explicitly associated via `labelledBy`, `describedBy`, `controls`, or `owns`.
 *
 * Unrelated sibling labels are NEVER applied.
 */
export function resolveNodeContext(
  node: NormalizedAccessibilityNode,
  index: RelationshipIndex
): ResolvedNodeContext {
  const selfParts: string[] = [];
  if (typeof node.name === 'string' && node.name.trim()) selfParts.push(node.name.trim());
  if (typeof node.description === 'string' && node.description.trim()) {
    selfParts.push(node.description.trim());
  }
  if (typeof node.placeholder === 'string' && node.placeholder.trim()) {
    selfParts.push(node.placeholder.trim());
  }
  if (typeof node.attributes?.roleDescription === 'string' && node.attributes.roleDescription.trim()) {
    selfParts.push(node.attributes.roleDescription.trim());
  }
  if (typeof node.attributes?.autocomplete === 'string' && node.attributes.autocomplete.trim()) {
    selfParts.push(node.attributes.autocomplete.trim());
  }

  let primarySource: ResolvedNodeContext['contextSource'] = 'self';
  const linkedParts: string[] = [];
  const seenIds = new Set<string>([node.id]);

  const addRefs = (
    ids: string[] | undefined,
    source: ResolvedNodeContext['contextSource']
  ) => {
    if (!ids || ids.length === 0) return;
    for (const refId of ids) {
      if (!refId || seenIds.has(refId) || index.duplicateIds.has(refId)) continue;
      const entry = index.byId.get(refId);
      if (!entry) continue;
      seenIds.add(refId);
      const texts = extractNodeLabelText(entry.node);
      if (texts.length > 0) {
        if (primarySource === 'self') primarySource = source;
        linkedParts.push(...texts);
      }
    }
  };

  addRefs(node.relationships?.labelledBy, 'labelledBy');
  addRefs(node.relationships?.describedBy, 'describedBy');
  addRefs(index.controlledBy.get(node.id), 'controls');
  addRefs(index.ownedBy.get(node.id), 'owns');

  const combined = [...selfParts, ...linkedParts].join(' ').trim();
  return {
    contextHint: combined,
    contextSource: primarySource,
  };
}
