import { useState, useEffect, useMemo, useCallback } from 'react';
import { Library, AlertTriangle, Search, Archive, RotateCcw, Plus } from 'lucide-react';
import { VerdictBadge } from '../components/ui/verdict-badge';
import { MetricCard } from '../components/ui/metric-card';

interface LibraryRule {
  id: number;
  technique: string;
  version: number;
  title: string;
  source: string;
  model: string | null;
  prompt: string | null;
  origin: string | null;
  created_at: string;
  status: 'ready' | 'quarantined' | 'retired';
  verdict: string;
  verdict_v1: string;
  evasions_caught: number;
  robust: number;
}

interface HistoryRow { id: number; at: string; action: string; from_status: string | null; to_status: string | null; note: string | null; }

interface LibrarySummary {
  rules: number;
  by_status: Record<string, number>;
  techniques: number;
  techniques_ready: number;
  techniques_robust: number;
}

const STATUS_STYLE: Record<string, string> = {
  ready: 'text-pass bg-pass-muted border-pass-edge',
  quarantined: 'text-critical bg-critical-muted border-critical-edge',
  retired: 'text-fg-muted bg-panel-inset border-edge',
};

export const RuleLibraryView = () => {
  const [summary, setSummary] = useState<LibrarySummary | null>(null);
  const [rules, setRules] = useState<LibraryRule[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<string>('');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<{ rule: LibraryRule & { rule_text: string }; history: HistoryRow[] } | null>(null);
  const [adding, setAdding] = useState(false);
  const [newTech, setNewTech] = useState('');
  const [newRule, setNewRule] = useState('');
  const [message, setMessage] = useState<string | null>(null);

  const load = useCallback(() => {
    fetch('/api/library')
      .then(r => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); })
      .then(d => { setSummary(d.summary); setRules(d.rules); setError(null); })
      .catch(e => setError(e.message || 'Failed to load the rule library'));
  }, []);

  useEffect(() => { load(); }, [load]);

  const open = (id: number) => {
    fetch(`/api/library/rule/${id}`).then(r => r.json()).then(setSelected);
  };

  const changeStatus = (id: number, to: string) => {
    fetch(`/api/library/rule/${id}/status`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status: to }),
    }).then(r => r.json()).then(d => {
      if (d.error) { setMessage(d.error); return; }
      setMessage(null); load(); open(id);
    });
  };

  const addRule = () => {
    fetch('/api/library', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ technique: newTech.trim(), rule: newRule }),
    }).then(r => r.json()).then(d => {
      if (d.error) { setMessage(d.error); return; }
      setMessage(d.created
        ? `Added ${d.rule.technique} version ${d.rule.version}: gate v2 verdict ${d.rule.verdict}, status ${d.rule.status}.`
        : `This rule is already stored as ${d.rule.technique} version ${d.rule.version}.`);
      setNewRule(''); setAdding(false); load(); open(d.rule.id);
    });
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rules.filter(r =>
      (!status || r.status === status) &&
      (!q || r.technique.toLowerCase().includes(q) || (r.title || '').toLowerCase().includes(q) ||
        (r.model || r.source).toLowerCase().includes(q)));
  }, [rules, status, search]);

  if (error) {
    return (
      <div className="bg-critical-muted border border-critical-edge rounded-lg p-4 text-critical text-sm">
        <AlertTriangle className="w-4 h-4 inline mr-2" />{error}
      </div>
    );
  }
  if (!summary) return <div className="flex items-center justify-center h-64 text-fg-muted text-sm animate-pulse">Loading rule library...</div>;

  return (
    <div className="space-y-6">
      <div className="bg-panel p-3 rounded-2xl border border-edge flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-fg flex items-center gap-2"><Library className="w-4 h-4 text-brand" />Rule Library</h2>
          <p className="text-xs text-fg-muted mt-0.5">
            Every rule is checked by gate v2 when it is added. Ready means it passed; quarantined rules are kept but never offered for use.
          </p>
        </div>
        <button onClick={() => setAdding(a => !a)}
          className="text-xs px-3 py-1.5 rounded-lg border border-edge bg-panel-inset hover:border-edge-hover text-fg flex items-center gap-1.5">
          <Plus className="w-3.5 h-3.5" />Add rule
        </button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <MetricCard label="Rules stored" value={summary.rules} detail={`${summary.techniques} techniques`} />
        <MetricCard label="Ready" value={summary.by_status.ready ?? 0} detail={`${summary.techniques_ready} techniques have one`} />
        <MetricCard label="Quarantined" value={summary.by_status.quarantined ?? 0} detail="failed gate v2" />
        <MetricCard label="Robust techniques" value={summary.techniques_robust} detail="a ready rule that also catches all 3 evasions" />
      </div>

      {message && <div className="text-xs text-warn bg-warn-muted border border-warn-edge rounded-lg p-2">{message}</div>}

      {adding && (
        <div className="bg-panel rounded-2xl border border-edge p-4 space-y-3">
          <input value={newTech} onChange={e => setNewTech(e.target.value)} placeholder="Technique, for example T1105"
            className="w-full text-sm bg-panel-inset border border-edge rounded-lg px-3 py-2 text-fg" />
          <textarea value={newRule} onChange={e => setNewRule(e.target.value)} rows={10} placeholder="Sigma rule (YAML)"
            className="w-full font-mono text-xs bg-panel-inset border border-edge rounded-lg px-3 py-2 text-fg" />
          <button onClick={addRule} disabled={!newTech.trim() || !newRule.trim()}
            className="text-xs px-3 py-1.5 rounded-lg bg-brand text-background disabled:opacity-40">Check with gate v2 and store</button>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-5 gap-4">
        <div className="xl:col-span-3 bg-panel rounded-2xl border border-edge overflow-hidden">
          <div className="p-3 flex flex-wrap gap-2 border-b border-edge">
            <div className="relative flex-1 min-w-[180px]">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-fg-muted" />
              <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search technique, title or model"
                className="w-full text-sm bg-panel-inset border border-edge rounded-lg pl-8 pr-3 py-1.5 text-fg" />
            </div>
            {['', 'ready', 'quarantined', 'retired'].map(s => (
              <button key={s || 'all'} onClick={() => setStatus(s)}
                className={`text-xs px-2.5 py-1 rounded-lg border ${status === s ? 'border-brand text-fg' : 'border-edge text-fg-muted'}`}>
                {s || 'all'}
              </button>
            ))}
          </div>
          <div className="max-h-[560px] overflow-y-auto">
            <table className="w-full text-sm">
              <thead className="text-xs text-fg-muted sticky top-0 bg-panel">
                <tr><th className="text-left p-2">Technique</th><th className="text-left p-2">Ver</th><th className="text-left p-2">Source</th>
                  <th className="text-left p-2">Gate v2</th><th className="text-left p-2">Evasions</th><th className="text-left p-2">Status</th></tr>
              </thead>
              <tbody>
                {filtered.map(r => (
                  <tr key={r.id} onClick={() => open(r.id)}
                    className={`border-t border-edge cursor-pointer hover:bg-panel-inset ${selected?.rule.id === r.id ? 'bg-panel-inset' : ''}`}>
                    <td className="p-2 font-mono">{r.technique}</td>
                    <td className="p-2">{r.version}</td>
                    <td className="p-2 text-xs text-fg-muted">{r.source === 'model' ? `${r.model} ${r.prompt}` : r.source}</td>
                    <td className="p-2"><VerdictBadge verdict={r.verdict} /></td>
                    <td className="p-2 text-xs tabular-nums">{r.evasions_caught}/3</td>
                    <td className="p-2"><span className={`text-xs px-1.5 py-0.5 rounded border ${STATUS_STYLE[r.status]}`}>{r.status}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {filtered.length === 0 && <div className="p-6 text-center text-sm text-fg-muted">No rules match.</div>}
          </div>
        </div>

        <div className="xl:col-span-2 bg-panel rounded-2xl border border-edge p-4 space-y-3">
          {!selected ? (
            <div className="text-sm text-fg-muted">Pick a rule to see its text and history.</div>
          ) : (
            <>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-sm font-semibold text-fg">{selected.rule.technique} version {selected.rule.version}</div>
                  <div className="text-xs text-fg-muted">{selected.rule.title}</div>
                  <div className="text-xs text-fg-muted mt-1">FYP-I gate: {selected.rule.verdict_v1}. Gate v2: {selected.rule.verdict}.</div>
                </div>
                {selected.rule.status === 'retired' ? (
                  <button onClick={() => changeStatus(selected.rule.id, selected.rule.verdict === 'PASS' ? 'ready' : 'quarantined')}
                    className="text-xs px-2.5 py-1 rounded-lg border border-edge text-fg flex items-center gap-1"><RotateCcw className="w-3.5 h-3.5" />Restore</button>
                ) : (
                  <button onClick={() => changeStatus(selected.rule.id, 'retired')}
                    className="text-xs px-2.5 py-1 rounded-lg border border-edge text-fg flex items-center gap-1"><Archive className="w-3.5 h-3.5" />Retire</button>
                )}
              </div>
              <pre className="text-xs font-mono bg-panel-inset border border-edge rounded-lg p-3 overflow-auto max-h-[320px] whitespace-pre">{selected.rule.rule_text}</pre>
              <div>
                <div className="text-xs font-semibold text-fg-muted mb-1">History</div>
                <ul className="space-y-1">
                  {selected.history.map(h => (
                    <li key={h.id} className="text-xs text-fg-muted">
                      <span className="font-mono">{h.at.replace('T', ' ')}</span> {h.action}
                      {h.to_status && <> to <b className="text-fg">{h.to_status}</b></>}{h.note && <>: {h.note}</>}
                    </li>
                  ))}
                </ul>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
