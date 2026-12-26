import React from 'react';
import {
  Activity,
  BookOpen,
  Cpu,
  FileSliders,
  GitFork,
  LayoutDashboard,
  ScanEye,
  ShieldCheck,
  X,
} from 'lucide-react';

export type NavSectionId =
  | 'overview'
  | 'engine'
  | 'accessibility'
  | 'gateway'
  | 'cua'
  | 'policies'
  | 'logs'
  | 'docs';

interface NavItem {
  id: NavSectionId;
  label: string;
  available: boolean;
  icon: React.ComponentType<{ className?: string }>;
}

export const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', available: false, icon: LayoutDashboard },
  { id: 'engine', label: 'Visual Privacy Engine', available: true, icon: ScanEye },
  { id: 'accessibility', label: 'Accessibility Engine', available: true, icon: GitFork },
  { id: 'gateway', label: 'Unified Gateway', available: true, icon: ShieldCheck },
  { id: 'cua', label: 'Synthetic CUA (Phase 1)', available: true, icon: Cpu },
  { id: 'policies', label: 'Privacy Policies', available: false, icon: FileSliders },
  { id: 'logs', label: 'Activity Logs', available: false, icon: Activity },
  { id: 'docs', label: 'Documentation', available: false, icon: BookOpen },
];

interface SidebarNavProps {
  activeSection: NavSectionId;
  onSelectSection: (section: NavSectionId) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export const SidebarNav: React.FC<SidebarNavProps> = ({
  activeSection,
  onSelectSection,
  mobileOpen,
  onCloseMobile,
}) => {
  const handleSelect = (id: NavSectionId) => {
    onSelectSection(id);
    onCloseMobile();
  };

  const navContent = (
    <div className="flex h-full flex-col justify-between bg-[#0D1219] border-r border-[#1E2936]">
      <div>
        <div className="flex items-center justify-between px-5 h-16 border-b border-[#1E2936]">
          <div className="flex items-center gap-2.5 min-w-0">
            <ShieldCheck className="w-5 h-5 text-[#22C55E] shrink-0" />
            <span className="font-display text-base font-semibold tracking-tight text-[#E6EDF3] whitespace-nowrap truncate">
              Privacy Firewall
            </span>
          </div>
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="lg:hidden p-2 rounded-md text-[#8B98A9] hover:text-[#E6EDF3] hover:bg-[#161E29] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav aria-label="Primary navigation" className="p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelect(item.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-md text-sm font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E] ${
                  isActive
                    ? 'bg-[#16A34A]/12 text-[#E6EDF3] border border-[#16A34A]/40'
                    : 'text-[#8B98A9] hover:text-[#E6EDF3] hover:bg-[#141B24] border border-transparent'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon
                    className={`w-4 h-4 shrink-0 ${
                      isActive ? 'text-[#22C55E]' : 'text-[#64748B]'
                    }`}
                  />
                  <span className="whitespace-nowrap truncate">{item.label}</span>
                </span>
                {!item.available && (
                  <span className="text-[11px] font-normal text-[#64748B] whitespace-nowrap shrink-0">
                    Soon
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      <div className="p-4 border-t border-[#1E2936] text-xs text-[#8B98A9] space-y-2">
        <div className="font-medium text-[#CBD5E1]">Privacy Firewall v0.2</div>
        <p className="leading-relaxed text-[#64748B]">
          Browser-local OCR, canvas masking, and accessibility tree sanitization prototype.
        </p>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block w-[260px] shrink-0 h-screen sticky top-0">
        {navContent}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-[260px] max-w-[85vw] h-full">
            {navContent}
          </aside>
        </div>
      )}
    </>
  );
};
