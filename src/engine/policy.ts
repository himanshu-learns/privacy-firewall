import type {
  DetectionCertainty,
  PrivacyPolicyConfig,
  SensitiveCategory,
} from './types';

/**
 * Pure, framework-independent privacy policy helpers shared by the
 * Visual Privacy Engine (v0.1) and Accessibility Privacy Engine (v0.2).
 * Must have zero DOM, React, Canvas, OCR, or network dependencies.
 */
export function isCategoryProtected(
  category: SensitiveCategory,
  policy: PrivacyPolicyConfig
): boolean {
  switch (category) {
    case 'email':
      return policy.protectEmails;
    case 'phone':
      return policy.protectPhones;
    case 'bank_account':
    case 'payment_card':
      return policy.protectFinancial;
    case 'api_key':
      return policy.protectApiKeys;
    case 'ip_address':
      return policy.protectIpAddresses;
  }
}

export interface PolicyEvaluationOutcome {
  policyEnabled: boolean;
  shouldRedact: boolean;
  requiresReview: boolean;
  reason: string;
}

/**
 * Evaluates whether a detected sensitive item must be redacted under the
 * active PrivacyPolicyConfig. Semantic protected fields (passwords, OTP,
 * CVV/CSC) cannot be silently bypassed by disabling category toggles or
 * uncertain-masking toggles.
 */
export function evaluatePolicyDecision(
  category: SensitiveCategory,
  certainty: DetectionCertainty,
  policy: PrivacyPolicyConfig,
  options?: { isSemanticProtected?: boolean }
): PolicyEvaluationOutcome {
  const isSemanticProtected = options?.isSemanticProtected === true;
  const policyEnabled = isSemanticProtected || isCategoryProtected(category, policy);

  if (isSemanticProtected) {
    return {
      policyEnabled: true,
      shouldRedact: true,
      requiresReview: false,
      reason: 'Mandatory semantic secret protection (password/OTP/protected control)',
    };
  }

  if (!policyEnabled) {
    return {
      policyEnabled: false,
      shouldRedact: false,
      requiresReview: false,
      reason: 'Skipped (Policy Disabled)',
    };
  }

  if (certainty === 'confirmed') {
    return {
      policyEnabled: true,
      shouldRedact: true,
      requiresReview: false,
      reason: 'Redacted (Policy Match)',
    };
  }

  if (policy.redactUncertain) {
    return {
      policyEnabled: true,
      shouldRedact: true,
      requiresReview: false,
      reason: 'Redacted (Uncertain Auto-Mask)',
    };
  }

  return {
    policyEnabled: true,
    shouldRedact: false,
    requiresReview: true,
    reason: 'Review Required (Unmasked Uncertain)',
  };
}
