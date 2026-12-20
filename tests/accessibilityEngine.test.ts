import assert from 'node:assert/strict';
import test from 'node:test';
import {
  ACCESSIBILITY_SAMPLES,
  DEFAULT_PRIVACY_POLICY,
  detectSensitiveTextSpans,
  evaluatePolicyDecision,
  normalizeAccessibilityTree,
  REDACTED_PLACEHOLDERS,
  sanitizeAccessibilityTree,
  sanitizeRawAccessibilityTree,
  verifySanitizedAccessibilityTree,
  type AccessibilityTreeInput,
  type NormalizedAccessibilityNode,
  type PrivacyPolicyConfig,
} from '../src/engine/index.ts';

function deepFreeze<T>(obj: T): T {
  if (obj && typeof obj === 'object') {
    Object.freeze(obj);
    for (const value of Object.values(obj as Record<string, unknown>)) {
      deepFreeze(value);
    }
  }
  return obj;
}

function findNodeById(
  node: NormalizedAccessibilityNode | null,
  id: string
): NormalizedAccessibilityNode | null {
  if (!node) return null;
  if (node.id === id) return node;
  if (node.children) {
    for (const child of node.children) {
      const found = findNodeById(child, id);
      if (found) return found;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Refinement 1: Explicit cross-node label relationships
// ---------------------------------------------------------------------------

test('A1. Legitimate split label/value promotes banking context via labelledBy, controls, and owns', () => {
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    sourceFormat: 'generic',
    root: {
      id: 'root',
      role: 'form',
      name: 'Banking Form',
      children: [
        {
          id: 'lbl_acct',
          role: 'label',
          name: 'Settlement Bank Account Number',
          relationships: { controls: ['txt_via_controls'] },
        },
        {
          id: 'txt_via_controls',
          role: 'textbox',
          value: '849201746352',
        },
        {
          id: 'txt_via_labelledby',
          role: 'textbox',
          value: '738291046519',
          relationships: { labelledBy: ['lbl_acct'] },
        },
        {
          id: 'grp_owner',
          role: 'group',
          name: 'Wire Routing Number',
          relationships: { owns: ['txt_via_owns'] },
          children: [
            {
              id: 'txt_via_owns',
              role: 'textbox',
              value: '021000021',
            },
          ],
        },
      ],
    },
  };

  const res = sanitizeAccessibilityTree(tree, DEFAULT_PRIVACY_POLICY);
  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.equal(res.verified, true);
  assert.equal(res.exportable, true);
  assert.ok(res.sanitizedTree);

  const controlsDet = res.detections.find((d) => d.nodeId === 'txt_via_controls');
  assert.ok(controlsDet);
  assert.equal(controlsDet.category, 'bank_account');
  assert.equal(controlsDet.certainty, 'confirmed');
  assert.equal(controlsDet.contextSource, 'controls');
  assert.equal(findNodeById(res.sanitizedTree, 'txt_via_controls')?.value, REDACTED_PLACEHOLDERS.bank_account);

  const labelByDet = res.detections.find((d) => d.nodeId === 'txt_via_labelledby');
  assert.ok(labelByDet);
  assert.equal(labelByDet.category, 'bank_account');
  assert.equal(labelByDet.certainty, 'confirmed');
  assert.equal(labelByDet.contextSource, 'labelledBy');
  assert.equal(findNodeById(res.sanitizedTree, 'txt_via_labelledby')?.value, REDACTED_PLACEHOLDERS.bank_account);

  const ownsDet = res.detections.find((d) => d.nodeId === 'txt_via_owns');
  assert.ok(ownsDet);
  assert.equal(ownsDet.category, 'bank_account');
  assert.equal(ownsDet.certainty, 'confirmed');
  assert.equal(ownsDet.contextSource, 'owns');
  assert.equal(findNodeById(res.sanitizedTree, 'txt_via_owns')?.value, REDACTED_PLACEHOLDERS.bank_account);
});

test('A2. Negative Non-Bank relationship context stays uncertain and unrelated sibling labels do not promote', () => {
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    sourceFormat: 'generic',
    root: {
      id: 'root',
      role: 'form',
      children: [
        {
          id: 'lbl_bank_unrelated',
          role: 'label',
          name: 'Primary Bank Account Number',
          // NO controls/owns link to txt_sibling!
        },
        {
          id: 'txt_sibling',
          role: 'textbox',
          name: 'Tracking ID',
          value: '904827163549',
        },
        {
          id: 'lbl_nonbank',
          role: 'label',
          name: 'Reference Sequence (Non-Bank)',
          relationships: { controls: ['txt_nonbank'] },
        },
        {
          id: 'txt_nonbank',
          role: 'textbox',
          value: '904827163548',
          relationships: { labelledBy: ['lbl_nonbank'] },
        },
      ],
    },
  };

  const res = sanitizeAccessibilityTree(tree, DEFAULT_PRIVACY_POLICY);
  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.ok(res.sanitizedTree);

  const siblingDet = res.detections.find((d) => d.nodeId === 'txt_sibling');
  assert.ok(siblingDet, 'Uncertain long numeric value should still be detected');
  assert.equal(siblingDet.certainty, 'uncertain', 'Unrelated sibling label MUST NOT promote certainty');
  assert.equal(siblingDet.redacted, true, 'Uncertain value remains auto-redacted by default');
  assert.equal(findNodeById(res.sanitizedTree, 'txt_sibling')?.value, REDACTED_PLACEHOLDERS.uncertain);

  const nonBankDet = res.detections.find((d) => d.nodeId === 'txt_nonbank');
  assert.ok(nonBankDet);
  assert.equal(nonBankDet.certainty, 'uncertain', 'Non-Bank associated label MUST NOT promote certainty');
  assert.equal(nonBankDet.redacted, true);
  assert.equal(findNodeById(res.sanitizedTree, 'txt_nonbank')?.value, REDACTED_PLACEHOLDERS.uncertain);
});

// ---------------------------------------------------------------------------
// Refinement 2: URL and percent-encoded secret inspection
// ---------------------------------------------------------------------------

test('A3. URL user-info, query secrets, refresh_token, API keys, emails, IPs, fragments, and percent-encoded values are redacted', () => {
  const secretPass = 'Sup3rSecretPass';
  const accessToken = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig_val_9988';
  const refreshToken = 'rft_live_synthetic_1234567890';
  const apiKey = 'AIzaSySyntheticKey1234567890ABCDEFGH';
  const decodedEmail = 'alex.mercer@synthetic-example.test';
  const encodedEmail = 'alex.mercer%40synthetic-example.test';
  const doubleEncodedEmail = 'alex.mercer%2540synthetic-example.test';
  const ipAddr = '192.168.44.19';

  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    sourceFormat: 'cdp-ax',
    root: {
      id: 'doc',
      role: 'document',
      url: `https://demo_user:${secretPass}@${ipAddr}/oauth?access_token=${accessToken}&api_key=${apiKey}&note=${encodedEmail}&nested=${doubleEncodedEmail}#refresh_token=${refreshToken}`,
      children: [
        {
          id: 'lnk',
          role: 'link',
          name: 'Documentation',
          description: `See callback https://app.synthetic.test/cb?email=${encodedEmail}#token=tok_fragment_secret_987654`,
        },
      ],
    },
  };

  const res = sanitizeAccessibilityTree(tree, DEFAULT_PRIVACY_POLICY);
  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.equal(res.verified, true);
  assert.equal(res.exportable, true);
  assert.ok(res.sanitizedTree);

  const sanitizedJson = JSON.stringify(res.sanitizedTree);
  for (const leaked of [
    secretPass,
    accessToken,
    refreshToken,
    apiKey,
    decodedEmail,
    encodedEmail,
    doubleEncodedEmail,
    ipAddr,
    'tok_fragment_secret_987654',
  ]) {
    assert.equal(
      sanitizedJson.includes(leaked),
      false,
      `Expected URL secret "${leaked}" to be fully absent from sanitizedTree`
    );
  }

  // Ensure metadata records never leak raw or decoded URL values
  const metaJson = JSON.stringify({
    detections: res.detections,
    verificationNote: res.verificationNote,
  });
  for (const leaked of [secretPass, accessToken, refreshToken, apiKey, decodedEmail, encodedEmail, ipAddr]) {
    assert.equal(metaJson.includes(leaked), false, `Metadata leaked "${leaked}"`);
  }
});

test('A4. Cross-field duplicate secret survival fails closed during post-redaction verification', () => {
  const secret = 'sk_test_SyntheticSecret9876543210ABC';
  const snapshot = [
    {
      nodePath: 'root',
      id: 'root',
      role: 'textbox',
      rawRole: undefined,
      childCount: 0,
      boundsJson: 'null',
      statesJson: 'null',
      relsJson: 'null',
    },
  ];
  const corruptedSanitized: NormalizedAccessibilityNode = {
    id: 'root',
    role: 'textbox',
    value: REDACTED_PLACEHOLDERS.api_key,
    description: `Echoed encoded ${encodeURIComponent(secret)}`,
  };
  const check = verifySanitizedAccessibilityTree({
    originalSnapshot: snapshot,
    sanitizedTree: corruptedSanitized,
    policy: DEFAULT_PRIVACY_POLICY,
    ephemeralSecrets: new Set([secret]),
    mandatoryShortSecrets: new Set(),
    detections: [],
  });
  assert.equal(check.ok, false);
  assert.match(check.reason ?? '', /surviving redacted value/i);
});

// ---------------------------------------------------------------------------
// Refinement 3: Pure multiline span detection & shared policy rules
// ---------------------------------------------------------------------------

test('A5. detectSensitiveTextSpans is multiline offset-safe and omits raw matched text', () => {
  const line1 = 'First safe line';
  const email = 'alex.mercer@synthetic-example.test';
  const line2 = `Contact: ${email}`;
  const ip = '10.24.0.9';
  const line3 = `Host ${ip} ready`;
  const multiline = `${line1}\r\n${line2}\n${line3}`;

  const spans = detectSensitiveTextSpans(multiline);
  assert.equal(spans.length, 2);

  assert.equal(multiline.slice(spans[0].start, spans[0].end), email);
  assert.equal(spans[0].category, 'email');

  assert.equal(multiline.slice(spans[1].start, spans[1].end), ip);
  assert.equal(spans[1].category, 'ip_address');

  const serialized = JSON.stringify(spans);
  assert.equal(serialized.includes(email), false);
  assert.equal(serialized.includes(ip), false);
});

test('A6. Shared policy module cannot be bypassed for mandatory semantic secret fields', () => {
  const permissivePolicy: PrivacyPolicyConfig = {
    protectEmails: false,
    protectPhones: false,
    protectFinancial: false,
    protectApiKeys: false,
    protectIpAddresses: false,
    redactUncertain: false,
  };

  const mandatoryDecision = evaluatePolicyDecision('api_key', 'confirmed', permissivePolicy, {
    isSemanticProtected: true,
  });
  assert.equal(mandatoryDecision.shouldRedact, true);
  assert.equal(mandatoryDecision.policyEnabled, true);

  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'form',
      role: 'form',
      children: [
        {
          id: 'pwd',
          role: 'password',
          name: 'Password',
          value: 'abc',
          states: { protected: true },
          attributes: { inputType: 'password', autocomplete: 'current-password' },
        },
        {
          id: 'otp',
          role: 'textbox',
          name: 'One-Time Code',
          value: '482910',
          attributes: { autocomplete: 'one-time-code' },
        },
      ],
    },
  };

  const res = sanitizeAccessibilityTree(tree, permissivePolicy);
  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.equal(res.verified, true);
  assert.equal(findNodeById(res.sanitizedTree, 'pwd')?.value, REDACTED_PLACEHOLDERS.protected_field);
  assert.equal(findNodeById(res.sanitizedTree, 'otp')?.value, REDACTED_PLACEHOLDERS.protected_field);
  assert.equal(res.detections[0].tokenLength, null, 'Password length must not be leaked');
  assert.equal(JSON.stringify(res.detections).includes('abc'), false);
  assert.equal(JSON.stringify(res.detections).includes('482910'), false);

  // Explicit manual override attempting to unmask mandatory password must fail closed
  const bypassRes = sanitizeAccessibilityTree(tree, DEFAULT_PRIVACY_POLICY, {
    itemOverrides: { a11y_001: false },
  });
  assert.equal(bypassRes.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(bypassRes.verified, false);
  assert.equal(bypassRes.exportable, false);
  assert.equal(bypassRes.sanitizedTree, null);
  assert.equal(bypassRes.failureReasonCode, 'SEMANTIC_BYPASS_BLOCKED');
});

// ---------------------------------------------------------------------------
// Refinement 4: Fail-closed guarantees, limits, immutability, structural integrity
// ---------------------------------------------------------------------------

test('A7. Empty/structural-only trees, cycles, limits, unknownFields, and sensitive IDs fail closed', () => {
  // Structural-only tree with zero content fields -> INSUFFICIENT_COVERAGE
  const structuralOnly: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'win_empty',
      role: 'window',
      rawRole: 'AXWindow',
    },
  };
  const emptyRes = sanitizeAccessibilityTree(structuralOnly);
  assert.equal(emptyRes.verificationStatus, 'INSUFFICIENT_COVERAGE');
  assert.equal(emptyRes.verified, false);
  assert.equal(emptyRes.exportable, false);
  assert.equal(emptyRes.sanitizedTree, null);

  // Circular reference -> FAILED
  const cyclicRoot: NormalizedAccessibilityNode = { id: 'c1', role: 'group', name: 'Loop' };
  cyclicRoot.children = [cyclicRoot];
  const cyclicRes = sanitizeAccessibilityTree({ schemaVersion: '1.0', root: cyclicRoot });
  assert.equal(cyclicRes.verificationStatus, 'FAILED');
  assert.equal(cyclicRes.failureReasonCode, 'CIRCULAR_REFERENCE');
  assert.equal(cyclicRes.sanitizedTree, null);

  // Max depth exceeded -> FAILED
  const deepTree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'd0',
      role: 'group',
      children: [{ id: 'd1', role: 'group', children: [{ id: 'd2', role: 'textbox', value: 'ok' }] }],
    },
  };
  const depthRes = sanitizeAccessibilityTree(deepTree, DEFAULT_PRIVACY_POLICY, { maxDepth: 1 });
  assert.equal(depthRes.verificationStatus, 'FAILED');
  assert.equal(depthRes.failureReasonCode, 'MAX_DEPTH_EXCEEDED');
  assert.equal(depthRes.sanitizedTree, null);

  // Max nodes exceeded -> FAILED
  const nodeRes = sanitizeAccessibilityTree(deepTree, DEFAULT_PRIVACY_POLICY, { maxNodes: 2 });
  assert.equal(nodeRes.verificationStatus, 'FAILED');
  assert.equal(nodeRes.failureReasonCode, 'MAX_NODES_EXCEEDED');
  assert.equal(nodeRes.sanitizedTree, null);

  // Max field length exceeded -> FAILED
  const longFieldTree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: { id: 'lf', role: 'textbox', value: 'a'.repeat(50) },
  };
  const lenRes = sanitizeAccessibilityTree(longFieldTree, DEFAULT_PRIVACY_POLICY, { maxFieldLength: 20 });
  assert.equal(lenRes.verificationStatus, 'FAILED');
  assert.equal(lenRes.failureReasonCode, 'MAX_FIELD_LENGTH_EXCEEDED');
  assert.equal(lenRes.sanitizedTree, null);

  // Unclassified unknownFields in strict mode -> REVIEW_REQUIRED
  const unknownRes = sanitizeAccessibilityTree(ACCESSIBILITY_SAMPLES[2].tree);
  assert.equal(unknownRes.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(unknownRes.failureReasonCode, 'UNINSPECTABLE_UNKNOWN_FIELDS');
  assert.equal(unknownRes.sanitizedTree, null);

  // Sensitive data embedded in structural node id -> REVIEW_REQUIRED
  const sensitiveIdTree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'user:alex.mercer@synthetic-example.test',
      role: 'textbox',
      value: 'hello',
    },
  };
  const idRes = sanitizeAccessibilityTree(sensitiveIdTree);
  assert.equal(idRes.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(idRes.failureReasonCode, 'SENSITIVE_STRUCTURAL_IDENTIFIER');
  assert.equal(idRes.sanitizedTree, null);
});

test('A8. Input immutability, structural preservation, and unmasked uncertain REVIEW_REQUIRED', () => {
  const sample = structuredClone(ACCESSIBILITY_SAMPLES[0].tree);
  deepFreeze(sample);

  const res = sanitizeAccessibilityTree(sample, DEFAULT_PRIVACY_POLICY);
  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.equal(res.verified, true);
  assert.equal(res.exportable, true);
  assert.ok(res.sanitizedTree);

  // Structural properties preserved identically
  assert.equal(res.sanitizedTree.id, sample.root.id);
  assert.equal(res.sanitizedTree.role, sample.root.role);
  assert.deepEqual(res.sanitizedTree.bounds, sample.root.bounds);
  assert.equal(
    res.sanitizedTree.children?.[0].children?.length,
    sample.root.children?.[0].children?.length
  );
  assert.deepEqual(
    findNodeById(res.sanitizedTree, 'txt_acct')?.relationships,
    findNodeById(sample.root, 'txt_acct')?.relationships
  );

  // Original frozen object remains untouched
  assert.equal(
    findNodeById(sample.root, 'txt_email')?.value,
    'alex.mercer@synthetic-example.test'
  );

  // Disabling redactUncertain blocks export with REVIEW_REQUIRED
  const unmaskedRes = sanitizeAccessibilityTree(sample, {
    ...DEFAULT_PRIVACY_POLICY,
    redactUncertain: false,
  });
  assert.equal(unmaskedRes.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(unmaskedRes.verified, false);
  assert.equal(unmaskedRes.exportable, false);
  assert.equal(unmaskedRes.sanitizedTree, null);
});

test('A9. Agent-style field alias normalization works end-to-end without leaking values', () => {
  const rawAgentPayload = {
    id: 'win_0',
    role: 'AXWindow',
    title: 'Demo',
    frame: { left: 10, top: 20, right: 510, bottom: 420 },
    kids: [
      {
        nodeId: 'lbl_1',
        role: 'label',
        accessibleName: 'Bank Account Number',
        'aria-controls': 'fld_1',
      },
      {
        nodeId: 'fld_1',
        role: 'AXTextField',
        text: '849201746352',
        'aria-labelledby': 'lbl_1',
      },
      {
        nodeId: 'fld_2',
        role: 'SecureTextField',
        innerText: 'p@ss!',
        states: { masked: true },
      },
    ],
  };

  const normalized = normalizeAccessibilityTree(rawAgentPayload);
  assert.equal(normalized.root.role, 'window');
  assert.deepEqual(normalized.root.bounds, { x: 10, y: 20, width: 500, height: 400 });

  const res = sanitizeRawAccessibilityTree(rawAgentPayload);
  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.equal(findNodeById(res.sanitizedTree, 'fld_1')?.value, REDACTED_PLACEHOLDERS.bank_account);
  assert.equal(findNodeById(res.sanitizedTree, 'fld_2')?.value, REDACTED_PLACEHOLDERS.protected_field);
  assert.equal(JSON.stringify(res).includes('849201746352'), false);
  assert.equal(JSON.stringify(res).includes('p@ss!'), false);
});

// ---------------------------------------------------------------------------
// v0.2 Critical Accessibility Security Remediation — 20 Regression Tests
// ---------------------------------------------------------------------------

test('R1. Sensitive attributes.inputType is rejected with REVIEW_REQUIRED and never leaked', () => {
  const secret = 'alex.mercer@synthetic-example.test';
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'fld_inputtype',
      role: 'textbox',
      value: 'safe text',
      attributes: { inputType: secret },
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.failureReasonCode, 'INVALID_ATTRIBUTE');
  assert.equal(res.verified, false);
  assert.equal(res.exportable, false);
  assert.equal(res.sanitizedTree, null);
  assert.equal(JSON.stringify(res).includes(secret), false);
});

test('R2. Sensitive attributes.autocomplete is rejected with REVIEW_REQUIRED and never leaked', () => {
  const secret = 'sk_live_SyntheticAutoComplete1234567890';
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'fld_ac',
      role: 'textbox',
      value: 'safe text',
      attributes: { autocomplete: secret },
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.failureReasonCode, 'INVALID_ATTRIBUTE');
  assert.equal(res.sanitizedTree, null);
  assert.equal(JSON.stringify(res).includes(secret), false);
});

test('R3. Unexpected states keys fail closed with INVALID_STATES and never leak values', () => {
  const secret = 'leaked.state@synthetic-example.test';
  const tree = {
    schemaVersion: '1.0' as const,
    root: {
      id: 'fld_states',
      role: 'textbox' as const,
      value: 'safe',
      states: { focused: true, leakedNote: secret } as unknown as NormalizedAccessibilityNode['states'],
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'FAILED');
  assert.equal(res.failureReasonCode, 'INVALID_STATES');
  assert.equal(res.sanitizedTree, null);
  assert.equal(JSON.stringify(res).includes(secret), false);

  const rawRes = sanitizeRawAccessibilityTree({
    id: 'fld_states_raw',
    role: 'textbox',
    value: 'safe',
    states: { focused: true, leakedNote: secret },
  });
  assert.equal(rawRes.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(rawRes.failureReasonCode, 'INVALID_STATES');
  assert.equal(rawRes.sanitizedTree, null);
  assert.equal(JSON.stringify(rawRes).includes(secret), false);
});

test('R4. Invalid bounds types fail closed with INVALID_BOUNDS', () => {
  const secret = 'bounds-secret-1234567890';
  const tree = {
    schemaVersion: '1.0' as const,
    root: {
      id: 'fld_bounds',
      role: 'textbox' as const,
      value: 'safe',
      bounds: { x: secret, y: 0, width: 100, height: 20 } as unknown as NormalizedAccessibilityNode['bounds'],
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'FAILED');
  assert.equal(res.failureReasonCode, 'INVALID_BOUNDS');
  assert.equal(res.sanitizedTree, null);
  assert.equal(JSON.stringify(res).includes(secret), false);

  const negRes = sanitizeAccessibilityTree({
    schemaVersion: '1.0',
    root: {
      id: 'fld_bounds_neg',
      role: 'textbox',
      value: 'safe',
      bounds: { x: 0, y: 0, width: -10, height: 20 },
    },
  });
  assert.equal(negRes.verificationStatus, 'FAILED');
  assert.equal(negRes.failureReasonCode, 'INVALID_BOUNDS');
  assert.equal(negRes.sanitizedTree, null);
});

test('R5. Sensitive relationship identifiers trigger REVIEW_REQUIRED and never leak raw IDs', () => {
  const secretEmail = 'rel.secret@synthetic-example.test';
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'fld_rel',
      role: 'textbox',
      value: 'safe',
      relationships: { labelledBy: [secretEmail] },
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.failureReasonCode, 'SENSITIVE_RELATIONSHIP_ID');
  assert.equal(res.sanitizedTree, null);
  assert.equal(JSON.stringify(res).includes(secretEmail), false);
});

test('R6. Sensitive attributes.extra keys trigger REVIEW_REQUIRED and are omitted from metadata', () => {
  const secretKey = 'owner.email@synthetic-example.test';
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'fld_extra_key',
      role: 'textbox',
      value: 'safe',
      attributes: {
        extra: {
          [secretKey]: 'internal-note',
        },
      },
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.failureReasonCode, 'SENSITIVE_EXTRA_KEY');
  assert.equal(res.sanitizedTree, null);
  assert.equal(JSON.stringify(res).includes(secretKey), false);
  assert.ok(res.detections.some((d) => d.extraKeyRedacted === true));
});

test('R7. Shadowed label, text, and value aliases trigger SHADOWED_ALIAS_CONFLICT without leaking', () => {
  const hiddenEmail = 'shadow.email@synthetic-example.test';
  const hiddenLabel = 'Bank Account Secret Label';
  const raw = {
    id: 'win_shadow',
    role: 'textbox',
    name: 'Visible Safe Name',
    label: hiddenLabel,
    value: 'Visible Safe Value',
    text: hiddenEmail,
  };
  const res = sanitizeRawAccessibilityTree(raw);
  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.failureReasonCode, 'SHADOWED_ALIAS_CONFLICT');
  assert.equal(res.sanitizedTree, null);
  assert.equal(JSON.stringify(res).includes(hiddenEmail), false);
  assert.equal(JSON.stringify(res).includes(hiddenLabel), false);
});

test('R8. Shadowed child array aliases (children + kids) trigger SHADOWED_ALIAS_CONFLICT', () => {
  const hiddenSecret = 'shadow.kid@synthetic-example.test';
  const raw = {
    id: 'win_kids',
    role: 'group',
    children: [{ id: 'safe_child', role: 'text', value: 'hello' }],
    kids: [{ id: 'hidden_child', role: 'text', value: hiddenSecret }],
  };
  const res = sanitizeRawAccessibilityTree(raw);
  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.failureReasonCode, 'SHADOWED_ALIAS_CONFLICT');
  assert.equal(res.sanitizedTree, null);
  assert.equal(JSON.stringify(res).includes(hiddenSecret), false);
});

test('R9. Normalizer enforces maxDepth directly to prevent stack exhaustion', () => {
  let node: Record<string, unknown> = { id: 'leaf', role: 'text', value: 'end' };
  for (let i = 0; i < 15; i++) {
    node = { id: `lvl_${i}`, role: 'group', children: [node] };
  }
  assert.throws(() => normalizeAccessibilityTree(node, { maxDepth: 5 }), /MAX_DEPTH_EXCEEDED/);
  const res = sanitizeRawAccessibilityTree(node, DEFAULT_PRIVACY_POLICY, { maxDepth: 5 });
  assert.equal(res.verificationStatus, 'FAILED');
  assert.equal(res.failureReasonCode, 'MAX_DEPTH_EXCEEDED');
  assert.equal(res.sanitizedTree, null);
});

test('R10. OTP and PIN codes with explicit context are redacted', () => {
  const otp = '482910';
  const pin = '7391';
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'otp_box',
      role: 'text',
      value: `Your one-time verification code is OTP: ${otp}. ATM PIN: ${pin}.`,
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.ok(res.sanitizedTree);
  const serialized = JSON.stringify(res.sanitizedTree);
  assert.equal(serialized.includes(otp), false);
  assert.equal(serialized.includes(pin), false);
  assert.equal(JSON.stringify(res.detections).includes(otp), false);
  assert.equal(JSON.stringify(res.detections).includes(pin), false);
});

test('R11. CVV/CSC security codes with explicit context are redacted', () => {
  const cvv = '842';
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'cvv_note',
      role: 'text',
      value: `Card security code CVV: ${cvv}`,
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.ok(res.sanitizedTree);
  assert.equal(JSON.stringify(res.sanitizedTree).includes(cvv), false);
  assert.equal(JSON.stringify(res.detections).includes(cvv), false);
});

test('R12. US SSN patterns (hyphenated and contextual) are redacted', () => {
  const ssnHyphen = '123-45-6789';
  const ssnCompact = '987654321';
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'ssn_box',
      role: 'text',
      value: `Primary SSN ${ssnHyphen} | Backup SSN: ${ssnCompact}`,
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.ok(res.sanitizedTree);
  const out = JSON.stringify(res.sanitizedTree);
  assert.equal(out.includes(ssnHyphen), false);
  assert.equal(out.includes(ssnCompact), false);
  assert.equal(JSON.stringify(res.detections).includes(ssnHyphen), false);
  assert.equal(JSON.stringify(res.detections).includes(ssnCompact), false);
});

test('R13. Multiline PEM private key block is fully redacted without leaking body', () => {
  const pemBody = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtestsecret';
  const pem = `-----BEGIN PRIVATE KEY-----\n${pemBody}\n-----END PRIVATE KEY-----`;
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'key_dump',
      role: 'text',
      value: `Config:\n${pem}\nDone`,
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.ok(res.sanitizedTree);
  const out = JSON.stringify(res.sanitizedTree);
  assert.equal(out.includes('BEGIN PRIVATE KEY'), false);
  assert.equal(out.includes(pemBody), false);
  assert.equal(out.includes('END PRIVATE KEY'), false);
  assert.equal(JSON.stringify(res.detections).includes(pemBody), false);
});

test('R14. Previous-line explicit account-number label promotes value while preserving Non-Bank protection', () => {
  const acct = '849201746352';
  const nonBank = '904827163549';
  const spans = detectSensitiveTextSpans(
    `Account Number:\n${acct}\n\nReference Sequence (Non-Bank):\n${nonBank}`
  );
  const acctSpan = spans.find((s) => s.tokenLength === acct.length && s.start < 35);
  assert.ok(acctSpan);
  assert.equal(acctSpan.category, 'bank_account');
  assert.equal(acctSpan.certainty, 'confirmed');

  const nonBankSpan = spans.find((s) => s.start > 35);
  assert.ok(nonBankSpan);
  assert.equal(nonBankSpan.certainty, 'uncertain');
});

test('R15. Cookie and CSRF URL parameters are redacted while benign locale/sort params stay intact', () => {
  const cookieVal = 'sessionid_synthetic_99887766';
  const csrfVal = 'csrf_synthetic_aabbccddeeff';
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'url_cookies',
      role: 'link',
      url: `https://app.synthetic.test/dashboard?cookie=${cookieVal}&x_csrf_token=${csrfVal}&code=en_US&key=sort_asc&account=personal`,
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.ok(res.sanitizedTree);
  const outUrl = res.sanitizedTree.url ?? '';
  assert.equal(outUrl.includes(cookieVal), false);
  assert.equal(outUrl.includes(csrfVal), false);
  assert.equal(outUrl.includes('code=en_US'), true);
  assert.equal(outUrl.includes('key=sort_asc'), true);
  assert.equal(outUrl.includes('account=personal'), true);
});

test('R16. Protocol-relative URLs with user-info credentials and access tokens are fully redacted', () => {
  const user = 'admin_proto';
  const pass = 'Sup3rPass99';
  const tok = 'tok_proto_relative_1234567890';
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'proto_rel',
      role: 'link',
      url: `//${user}:${pass}@api.synthetic.test/v1?access_token=${tok}`,
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.ok(res.sanitizedTree);
  const outUrl = res.sanitizedTree.url ?? '';
  assert.equal(outUrl.includes(user), false);
  assert.equal(outUrl.includes(pass), false);
  assert.equal(outUrl.includes(tok), false);
  assert.equal(JSON.stringify(res.detections).includes(pass), false);
});

test('R17. Duplicate node IDs fail closed with DUPLICATE_NODE_ID', () => {
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'root',
      role: 'form',
      children: [
        { id: 'dup', role: 'label', name: 'Bank Account Number' },
        { id: 'dup', role: 'label', name: 'Safe Label' },
        { id: 'val', role: 'textbox', value: '849201746352', relationships: { labelledBy: ['dup'] } },
      ],
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.failureReasonCode, 'DUPLICATE_NODE_ID');
  assert.equal(res.sanitizedTree, null);
  assert.equal(res.exportable, false);
});

test('R18. Sensitive node IDs never appear in detections, verificationNote, or errorMessage', () => {
  const secretId = 'alex.mercer@synthetic-example.test';
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: secretId,
      role: 'textbox',
      value: 'normal field',
      unknownFields: { custom: true },
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.sanitizedTree, null);
  assert.equal(JSON.stringify(res.detections).includes(secretId), false);
  assert.equal((res.verificationNote ?? '').includes(secretId), false);
  assert.equal((res.errorMessage ?? '').includes(secretId), false);
  assert.ok(res.detections.every((d) => d.isNodeIdRedacted === true));
});

test('R19. Short mandatory password echoed in another field triggers ECHOED_SHORT_SECRET', () => {
  const shortPwd = 'abc';
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'form_pwd',
      role: 'form',
      children: [
        {
          id: 'pwd',
          role: 'password',
          name: 'Password',
          value: shortPwd,
          attributes: { inputType: 'password' },
          description: `Hint: ${shortPwd}`,
        },
      ],
    },
  };
  const res = sanitizeAccessibilityTree(tree);
  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.failureReasonCode, 'ECHOED_SHORT_SECRET');
  assert.equal(res.sanitizedTree, null);
  assert.equal(res.exportable, false);
});

test('R20. Manual override unmasking a confirmed sensitive detection returns MANUAL_OVERRIDE_UNMASKED', () => {
  const email = 'confirmed.override@synthetic-example.test';
  const tree: AccessibilityTreeInput = {
    schemaVersion: '1.0',
    root: {
      id: 'email_box',
      role: 'textbox',
      value: email,
    },
  };
  const res = sanitizeAccessibilityTree(tree, DEFAULT_PRIVACY_POLICY, {
    itemOverrides: { a11y_001: false },
  });
  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.failureReasonCode, 'MANUAL_OVERRIDE_UNMASKED');
  assert.equal(res.sanitizedTree, null);
  assert.equal(res.exportable, false);
  assert.equal(JSON.stringify(res).includes(email), false);
});
