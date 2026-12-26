import React from 'react';
import { ArrowRight, ShieldAlert } from 'lucide-react';
import type { NavSectionId } from './SidebarNav';

interface ComingSoonSectionProps {
  section: Exclude<NavSectionId, 'engine' | 'accessibility' | 'gateway' | 'cua'>;
  onNavigateToEngine: () => void;
}

const SECTION_DETAILS: Record<
  Exclude<NavSectionId, 'engine' | 'accessibility' | 'gateway' | 'cua'>,
  {
    title: string;
    subtitle: string;
    plannedCapabilities: Array<{ title: string; detail: string }>;
  }
> = {
  overview: {
    title: 'Overview',
    subtitle:
      'System posture summary and computer-use agent integration controls are scheduled for a post-v0.1 release.',
    plannedCapabilities: [
      {
        title: 'CUA Runtime Bridge',
        detail:
          'Intercept agent screenshot frames before model inference once the local visual engine SDK is finalized.',
      },
      {
        title: 'Multi-Frame Session Telemetry',
        detail:
          'Aggregate non-sensitive redaction counts across agent workflows without storing raw screenshots.',
      },
      {
        title: 'Boundary Enforcement Health',
        detail:
          'Verify local worker readiness, policy checksums, and agent sandbox handshakes.',
      },
    ],
  },
  policies: {
    title: 'Privacy Policies',
    subtitle:
      'Reusable workspace policy profiles, custom regex packs, and organization presets are coming soon. Use the inline toggles inside the Visual Privacy Engine for v0.1.',
    plannedCapabilities: [
      {
        title: 'Custom Pattern Rulesets',
        detail:
          'Author and validate domain-specific identifiers such as internal employee IDs or tenant prefixes.',
      },
      {
        title: 'Agent Role Profiles',
        detail:
          'Bind strict or permissive redaction policies per computer-use agent task.',
      },
      {
        title: 'Deterministic JSON Policy Export',
        detail:
          'Share versioned policy files across local SDK deployments.',
      },
    ],
  },
  logs: {
    title: 'Activity Logs',
    subtitle:
      'Privacy-safe local audit history (recording timestamps, rule hits, and verification digests without storing sensitive values) is coming soon.',
    plannedCapabilities: [
      {
        title: 'Zero-Value Audit Trail',
        detail:
          'Track redaction counts, category frequencies, and verification states without persisting PII.',
      },
      {
        title: 'Compliance Export',
        detail:
          'Export anonymized session audit summaries in JSON or CSV formats.',
      },
      {
        title: 'Verification Failure Alerts',
        detail:
          'Inspect blocked export events where pixel verification could not confirm opaque masking.',
      },
    ],
  },
  docs: {
    title: 'Documentation',
    subtitle:
      'Full SDK API reference and CUA adapter guides are coming soon. Below are the exact technical boundaries implemented in Visual Privacy Engine v0.1.',
    plannedCapabilities: [
      {
        title: 'Decoupled Engine Module',
        detail:
          'Core OCR extraction, pattern validators, and canvas masking live independently from React components for future SDK packaging.',
      },
      {
        title: 'Local-Only Execution Guarantee',
        detail:
          'All image decoding, Tesseract.js OCR recognition, and canvas rendering execute exclusively inside browser memory.',
      },
      {
        title: 'Validation & Uncertain Separation',
        detail:
          'Financial numbers are checked with Luhn and ISO 13616 Mod-97 or banking context before automatic masking.',
      },
    ],
  },
};

export const ComingSoonSection: React.FC<ComingSoonSectionProps> = ({
  section,
  onNavigateToEngine,
}) => {
  const info = SECTION_DETAILS[section];

  return (
    <div className="max-w-4xl space-y-6">
      <div className="bg-[#10161E] border border-[#1E2936] rounded-lg p-6 sm:p-8 space-y-5">
        <div className="flex flex-wrap items-center gap-2 text-xs text-[#8B98A9]">
          <span className="text-[#22C55E] font-medium">Coming Soon</span>
          <span aria-hidden="true">·</span>
          <span>Scheduled Post-v0.1</span>
          <span aria-hidden="true">·</span>
          <span>Not Active in Prototype</span>
        </div>

        <div className="space-y-2">
          <h1 className="text-2xl font-semibold text-[#E6EDF3] tracking-tight">
            {info.title}
          </h1>
          <p className="text-sm text-[#8B98A9] leading-relaxed max-w-2xl">
            {info.subtitle}
          </p>
        </div>

        <div className="pt-2">
          <button
            type="button"
            onClick={onNavigateToEngine}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-md bg-[#16A34A] hover:bg-[#15803D] text-white text-sm font-medium transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
          >
            <span>Open Visual Privacy Engine</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        </div>
      </div>

      <div className="bg-[#10161E] border border-[#1E2936] rounded-lg divide-y divide-[#1E2936]">
        <div className="px-6 py-4">
          <h2 className="text-sm font-semibold text-[#E6EDF3]">
            Planned Capabilities
          </h2>
        </div>
        {info.plannedCapabilities.map((item) => (
          <div key={item.title} className="px-6 py-4 space-y-1">
            <h3 className="text-sm font-medium text-[#E6EDF3]">{item.title}</h3>
            <p className="text-xs text-[#8B98A9] leading-relaxed">{item.detail}</p>
          </div>
        ))}
      </div>

      <div className="bg-[#10161E] border border-[#1E2936] rounded-lg p-6 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-[#E6EDF3]">
          <ShieldAlert className="w-4 h-4 text-[#D97706] shrink-0" />
          <h2>v0.1 Technical Scope Boundaries</h2>
        </div>
        <p className="text-xs text-[#8B98A9] leading-relaxed">
          This first technical prototype protects only static PNG and JPEG screenshots
          explicitly loaded into the Visual Privacy Engine. It does not integrate with
          CUA, intercept live desktop frames, sanitize accessibility trees, protect
          voice/video streams, or control computer-use agent actions, and it does not
          guarantee complete privacy.
        </p>
      </div>
    </div>
  );
};
