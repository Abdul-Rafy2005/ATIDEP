import { useEffect, useRef } from 'react';
import { Search, Sun, Moon, PanelLeft } from 'lucide-react';

interface HeaderProps {
  searchQuery: string;
  setSearchQuery: (q: string) => void;
  activeTab: string;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onToggleSidebar?: () => void;
}

export const Header = ({ searchQuery, setSearchQuery, activeTab, theme, onToggleTheme, onToggleSidebar }: HeaderProps) => {
  const searchRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); searchRef.current?.focus(); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
  const tabTitles: Record<string, string> = {
    overview: 'Overview',
    coverage: 'ATT&CK Coverage Matrix',
    runs: 'Evaluation Runs',
    gate: 'Gate Validator',
    pipeline: 'Pipeline Studio',
    priority: 'Priority Backlog',
    library: 'Rule Library',
  reports: 'Report to Rules',
  history: 'Coverage History',
  sandbox: 'Sandbox Report',
  };

  return (
    <header className="bg-panel border-b border-edge px-5 py-3 flex items-center justify-between sticky top-0 z-30">
      <div className="flex items-center gap-4">
        <button onClick={onToggleSidebar} title="Show or hide the sidebar" aria-label="Toggle sidebar"
          className="p-1.5 rounded-lg text-fg-muted hover:text-fg hover:bg-panel-hover transition-colors cursor-pointer">
          <PanelLeft className="w-4 h-4" />
        </button>
        <h1 className="text-base font-semibold text-fg tracking-tight">{tabTitles[activeTab] || 'Dashboard'}</h1>
        <div className="hidden lg:flex items-center relative">
          <Search className="w-3.5 h-3.5 text-fg-muted absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            ref={searchRef}
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search..."
            className="bg-panel-inset border border-edge rounded-lg pl-9 pr-3 py-1.5 text-sm text-fg w-72 focus:border-brand focus:outline-none focus-visible:ring-1 focus-visible:ring-brand/40 transition-colors placeholder:text-fg-muted"
          />
          <kbd className="absolute right-2.5 top-1/2 -translate-y-1/2 text-xs text-fg-muted border border-edge rounded px-1.5 py-px">Ctrl K</kbd>
        </div>
      </div>

      <div className="flex items-center gap-2.5">
        <button
          onClick={onToggleTheme}
          className="p-1.5 rounded-lg text-fg-muted hover:text-fg hover:bg-panel-hover transition-colors cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-brand/40"
          title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
        >
          {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
        </button>
        <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-panel-inset border border-edge text-fg-secondary text-xs" title="Frozen configuration from FROZEN.md. The Pipeline view shows whether the model was actually used.">
          <span>Local LLM</span>
          <span className="font-medium text-fg font-mono text-xs">qwen2.5-coder:14b</span>
        </div>
      </div>
    </header>
  );
};
