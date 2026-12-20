import React from 'react';
import type { PrivacyPolicyConfig } from '../engine';

interface RuleToggleDefinition {
  key: keyof PrivacyPolicyConfig;
  label: string;
  description: string;
}

const CORE_RULE_TOGGLES: RuleToggleDefinition[] = [
  {
    key: 'protectEmails',
    label: 'Protect emails',
    description: 'Detect RFC-style email addresses across UI text.',
  },
  {
    key: 'protectPhones',
    label: 'Protect phone numbers',
    description: 'Detect international and formatted telephone numbers.',
  },
  {
    key: 'protectFinancial',
    label: 'Protect financial identifiers',
    description: 'Luhn-validated cards, ISO IBANs, and contextual bank accounts.',
  },
  {
    key: 'protectApiKeys',
    label: 'Protect API keys',
    description: 'Provider tokens, JWTs, Bearer headers, and secret assignments.',
  },
  {
    key: 'protectIpAddresses',
    label: 'Protect IP addresses',
    description: 'Valid IPv4 and IPv6 host/network addresses.',
  },
];

interface PrivacySettingsPanelProps {
  policy: PrivacyPolicyConfig;
  onTogglePolicy: (key: keyof PrivacyPolicyConfig) => void;
  disabled?: boolean;
}

export const PrivacySettingsPanel: React.FC<PrivacySettingsPanelProps> = ({
  policy,
  onTogglePolicy,
  disabled = false,
}) => {
  const activeRuleCount = CORE_RULE_TOGGLES.filter((r) => policy[r.key]).length;

  return (
    <section
      aria-labelledby="privacy-settings-heading"
      className="bg-[#10161E] border border-[#1E2936] rounded-lg"
    >
      <div className="flex items-center justify-between gap-4 px-5 py-4 border-b border-[#1E2936]">
        <div>
          <h2
            id="privacy-settings-heading"
            className="text-sm font-semibold text-[#E6EDF3]"
          >
            Privacy Settings
          </h2>
          <p className="text-xs text-[#8B98A9] mt-0.5">
            Toggle detection rules for opaque black redaction.
          </p>
        </div>
        <span className="text-xs font-mono tabular-nums text-[#8B98A9] whitespace-nowrap shrink-0">
          {activeRuleCount} / {CORE_RULE_TOGGLES.length} active
        </span>
      </div>

      <div className="divide-y divide-[#1E2936]">
        {CORE_RULE_TOGGLES.map((rule) => {
          const checked = policy[rule.key];
          return (
            <div
              key={rule.key}
              className="flex items-center justify-between gap-4 px-5 py-3.5"
            >
              <div className="min-w-0">
                <label
                  htmlFor={`toggle-${rule.key}`}
                  className="block text-sm font-medium text-[#E6EDF3] cursor-pointer"
                >
                  {rule.label}
                </label>
                <p className="text-xs text-[#8B98A9] mt-0.5">{rule.description}</p>
              </div>
              <button
                id={`toggle-${rule.key}`}
                type="button"
                role="switch"
                aria-checked={checked}
                disabled={disabled}
                onClick={() => onTogglePolicy(rule.key)}
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E] disabled:opacity-50 disabled:cursor-not-allowed ${
                  checked
                    ? 'bg-[#16A34A] border-[#22C55E]'
                    : 'bg-[#1A2330] border-[#2D3B4E]'
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 rounded-full bg-white transition-transform duration-150 ${
                    checked ? 'translate-x-5' : 'translate-x-1'
                  }`}
                />
              </button>
            </div>
          );
        })}

        <div className="flex items-center justify-between gap-4 px-5 py-3.5 bg-[#0D1219]/60">
          <div className="min-w-0">
            <label
              htmlFor="toggle-redactUncertain"
              className="block text-sm font-medium text-[#E6EDF3] cursor-pointer"
            >
              Auto-redact uncertain detections
            </label>
            <p className="text-xs text-[#8B98A9] mt-0.5">
              On by default to mask uncertain candidates with reliable bounding boxes. Disabling requires manual review before export.
            </p>
          </div>
          <button
            id="toggle-redactUncertain"
            type="button"
            role="switch"
            aria-checked={policy.redactUncertain}
            disabled={disabled}
            onClick={() => onTogglePolicy('redactUncertain')}
            className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E] disabled:opacity-50 disabled:cursor-not-allowed ${
              policy.redactUncertain
                ? 'bg-[#D97706] border-[#F59E0B]'
                : 'bg-[#1A2330] border-[#2D3B4E]'
            }`}
          >
            <span
              className={`inline-block h-4 w-4 rounded-full bg-white transition-transform duration-150 ${
                policy.redactUncertain ? 'translate-x-5' : 'translate-x-1'
              }`}
            />
          </button>
        </div>
      </div>
    </section>
  );
};
