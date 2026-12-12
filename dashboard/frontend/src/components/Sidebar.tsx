import { LayoutDashboard, Grid3X3, ListFilter, CheckCircle2, Workflow, Shield, Library, FileText, History, Box, MoreVertical } from 'lucide-react';
import { AtidepLogo } from './AtidepLogo';

interface SidebarProps {
  activeTab: string;
  setActiveTab: (tab: string) => void;
  open?: boolean;
}

const navItems = [
  {
    group: 'Analysis',
    items: [
      { id: 'overview', label: 'Overview', icon: LayoutDashboard },
      { id: 'coverage', label: 'ATT&CK Coverage', icon: Grid3X3 },
      { id: 'runs', label: 'Evaluation Runs', icon: ListFilter },
    ],
  },
  {
    group: 'Engineering',
    items: [
      { id: 'gate', label: 'Gate Validator', icon: CheckCircle2 },
      { id: 'pipeline', label: 'Pipeline Studio', icon: Workflow },
      { id: 'priority', label: 'Priority Backlog', icon: Shield },
      { id: 'library', label: 'Rule Library', icon: Library },
  { id: 'reports', label: 'Report to Rules', icon: FileText },
  { id: 'history', label: 'Coverage History', icon: History },
  { id: 'sandbox', label: 'Sandbox Report', icon: Box },
    ],
  },
];

export const Sidebar = ({ activeTab, setActiveTab, open = true }: SidebarProps) => {
  if (!open) return null;
  return (
    <aside className="w-64 bg-sidebar text-sidebar-foreground border border-sidebar-border rounded-2xl flex flex-col select-none shrink-0 h-full overflow-hidden">
      {/* Brand */}
      <div className="px-4 pt-5 pb-4 flex items-center gap-3">
        <div className="w-10 h-10 rounded-xl bg-zinc-100 text-zinc-900 flex items-center justify-center shrink-0">
          <AtidepLogo className="w-6 h-6" size={24} />
        </div>
        <div className="leading-tight">
          <div className="text-sm font-semibold text-sidebar-accent-foreground">ATIDEP</div>
          <div className="text-xs text-fg-muted">Detection Engineering</div>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 overflow-y-auto px-3 py-2 space-y-6">
        {navItems.map((section) => (
          <div key={section.group}>
            <div className="px-3 mb-2 text-xs font-medium text-fg-muted">{section.group}</div>
            <div className="space-y-1">
              {section.items.map((item) => {
                const Icon = item.icon;
                const isActive = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => setActiveTab(item.id)}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm transition-colors cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/50 ${
                      isActive
                        ? 'bg-sidebar-accent text-sidebar-accent-foreground font-medium'
                        : 'text-sidebar-foreground hover:bg-sidebar-accent/60 hover:text-sidebar-accent-foreground'
                    }`}
                  >
                    <Icon className="w-[18px] h-[18px] shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* User */}
      <div className="p-3 border-t border-sidebar-border">
        <div className="flex items-center gap-3 px-2 py-2 rounded-lg">
          <div className="w-9 h-9 rounded-lg bg-sidebar-accent text-sidebar-accent-foreground text-xs font-semibold flex items-center justify-center shrink-0">AR</div>
          <div className="min-w-0 flex-1 leading-tight">
            <div className="text-sm font-medium text-sidebar-accent-foreground truncate">Abdul Rafy</div>
            <div className="text-xs text-fg-muted truncate">FAST-NUCES</div>
          </div>
          <MoreVertical className="w-4 h-4 text-fg-muted shrink-0" />
        </div>
      </div>
    </aside>
  );
};
