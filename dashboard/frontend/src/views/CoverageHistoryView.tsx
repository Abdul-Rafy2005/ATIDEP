import { useState, useEffect, useCallback } from 'react';
import { History, Camera, AlertTriangle, TrendingDown, TrendingUp } from 'lucide-react';
import { MetricCard } from '../components/ui/metric-card';

interface Counts { robust: number; validated: number; quarantined: number; testable: number; none: number; total: number; covered: number; }
interface Snapshot extends Counts { id: number; taken_at: string; note: string; }
interface Change { technique: string; name: string; from: string; to: string; reason?: string; }
interface SnapResult { snapshot_id: number; counts: Counts; regressions: Change[]; improvements: Change[]; previous_id: number | null; }

export const CoverageHistoryView = () => {
  const [now, setNow] = useState<{ counts: Counts; by_tactic: Record<string, { total: number; covered?: number }> } | null>(null);
  const [snaps, setSnaps] = useState<Snapshot[]>([]);
  const [note, setNote] = useState('');
  const [last, setLast] = useState<SnapResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    Promise.all([fetch('/api/coverage/now').then(r => r.json()), fetch('/api/coverage/history').then(r => r.json())])
      .then(([n, h]) => { setNow(n); setSnaps(h.snapshots); setError(null); })
      .catch(e => setError(e.message || 'Failed to load coverage'));
  }, []);
  useEffect(() => { load(); }, [load]);

  const snapshot = () => {
    fetch('/api/coverage/snapshot', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ note }) })
      .then(r => r.json()).then(d => { setLast(d); setNote(''); load(); });
  };

  if (error) return <div className="bg-critical-muted border border-critical-edge rounded-lg p-4 text-critical text-sm"><AlertTriangle className="w-4 h-4 inline mr-2" />{error}</div>;
  if (!now) return <div className="flex items-center justify-center h-64 text-fg-muted text-sm animate-pulse">Loading coverage...</div>;

  const c = now.counts;
  const maxCovered = Math.max(1, ...snaps.map(s => s.covered));
  return (
    <div className="space-y-6">
      <div className="bg-panel p-3 rounded-2xl border border-edge">
        <h2 className="text-sm font-semibold text-fg flex items-center gap-2"><History className="w-4 h-4 text-brand" />Coverage History</h2>
        <p className="text-xs text-fg-muted mt-0.5">
          Coverage of all {c.total} ATT&CK techniques, read from the rule library. A snapshot saves it; a technique whose status
          gets worse since the last snapshot is a regression.
        </p>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <MetricCard label="Covered" value={c.covered} detail={`of ${c.total} (${(100 * c.covered / c.total).toFixed(1)}%)`} />
        <MetricCard label="Robust" value={c.robust} detail="ready and catches all 3 evasions" />
        <MetricCard label="Quarantined only" value={c.quarantined} detail="rules exist, none passed" />
        <MetricCard label="Testable, no rule" value={c.testable} detail="we have test logs" />
        <MetricCard label="Snapshots" value={snaps.length} detail={snaps.length ? `last ${snaps[snaps.length - 1].taken_at.replace('T', ' ')}` : 'none yet'} />
      </div>

      <div className="bg-panel rounded-2xl border border-edge p-4 flex flex-wrap gap-2 items-center">
        <input value={note} onChange={e => setNote(e.target.value)} placeholder="Note, for example: after pipeline run on report X"
          className="flex-1 min-w-[220px] text-sm bg-panel-inset border border-edge rounded-lg px-3 py-1.5 text-fg" />
        <button onClick={snapshot} className="text-xs px-3 py-1.5 rounded-lg bg-brand text-background flex items-center gap-1.5">
          <Camera className="w-3.5 h-3.5" />Take snapshot
        </button>
      </div>

      {last && (
        <div className={`rounded-2xl border p-4 space-y-1 ${last.regressions.length ? 'bg-critical-muted border-critical-edge' : 'bg-panel border-edge'}`}>
          <div className="text-sm font-semibold text-fg">
            Snapshot {last.snapshot_id}: {last.regressions.length} regression(s), {last.improvements.length} improvement(s)
            {last.previous_id === null && ' (first snapshot, nothing to compare)'}
          </div>
          {last.regressions.map(r => (
            <div key={r.technique} className="text-xs text-critical flex gap-1.5"><TrendingDown className="w-3.5 h-3.5" />
              <span className="font-mono">{r.technique}</span> {r.name}: {r.from} to {r.to}. {r.reason}</div>
          ))}
          {last.improvements.map(r => (
            <div key={r.technique} className="text-xs text-pass flex gap-1.5"><TrendingUp className="w-3.5 h-3.5" />
              <span className="font-mono">{r.technique}</span> {r.name}: {r.from} to {r.to}</div>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="bg-panel rounded-2xl border border-edge p-4">
          <div className="text-xs font-semibold text-fg-muted mb-3">Covered techniques per snapshot</div>
          {snaps.length === 0 && <div className="text-sm text-fg-muted">No snapshots yet.</div>}
          <div className="space-y-1.5">
            {snaps.map(s => (
              <div key={s.id} className="flex items-center gap-2 text-xs">
                <span className="w-32 shrink-0 font-mono text-fg-muted">{s.taken_at.replace('T', ' ').slice(0, 16)}</span>
                <div className="flex-1 bg-panel-inset rounded h-3 overflow-hidden">
                  <div className="h-3 bg-brand" style={{ width: `${(100 * s.covered) / maxCovered}%` }} />
                </div>
                <span className="w-10 text-right tabular-nums text-fg">{s.covered}</span>
                <span className="w-40 truncate text-fg-muted" title={s.note}>{s.note}</span>
              </div>
            ))}
          </div>
        </div>
        <div className="bg-panel rounded-2xl border border-edge p-4">
          <div className="text-xs font-semibold text-fg-muted mb-3">Covered now, per tactic</div>
          <div className="space-y-1.5">
            {Object.entries(now.by_tactic).map(([t, v]) => (
              <div key={t} className="flex items-center gap-2 text-xs">
                <span className="w-40 shrink-0 text-fg-muted truncate">{t}</span>
                <div className="flex-1 bg-panel-inset rounded h-3 overflow-hidden">
                  <div className="h-3 bg-pass" style={{ width: `${(100 * (v.covered || 0)) / v.total}%` }} />
                </div>
                <span className="w-16 text-right tabular-nums text-fg">{v.covered || 0}/{v.total}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
