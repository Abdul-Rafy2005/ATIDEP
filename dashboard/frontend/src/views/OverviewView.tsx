import { useState, useEffect } from 'react';
import type { OverviewMetrics, RunItem } from '../types';
import { fallbackOverview, fallbackRuns } from '../data/fallback';
import { MetricCard } from '../components/ui/metric-card';
import { getRoleBadgeStyle } from '../components/ui/verdict-style';

interface OverviewViewProps {
  onNavigateTab: (tab: string) => void;
  onSelectRun?: (folder: string) => void;
}

interface RadarTacticData {
  id: string;
  name: string;
  coverage: number;
  threat: number | null;
  threatAvg: number | null;
  threatDate: string | null;
  coveredCount: number;
  totalCount: number;
  techniques: string;
}

interface TacticApiRow {
  tactic_id: string;
  tactic_name: string;
  total: number;
  covered: number;
  coverage_pct: number;
  threat_pct?: number | null;
  threat_avg_pct?: number | null;
  threat_groups_saved?: string | null;
  techniques?: string[];
}

const shortTacticName: Record<string, string> = {
  'TA0043': 'Recon',
  'TA0042': 'Resource Dev',
  'TA0001': 'Initial Access',
  'TA0002': 'Execution',
  'TA0003': 'Persistence',
  'TA0004': 'Priv Esc',
  'TA0005': 'Def Evasion',
  'TA0006': 'Cred Access',
  'TA0007': 'Discovery',
  'TA0008': 'Lateral Mvmt',
  'TA0009': 'Collection',
  'TA0011': 'C2',
  'TA0010': 'Exfiltration',
  'TA0040': 'Impact',
};

export const OverviewView = ({ onNavigateTab, onSelectRun }: OverviewViewProps) => {
  const [metrics, setMetrics] = useState<OverviewMetrics>(fallbackOverview);
  const [runs, setRuns] = useState<RunItem[]>(fallbackRuns);
  const [loading, setLoading] = useState(true);
  const [offline, setOffline] = useState(false);
  const [radarTactics, setRadarTactics] = useState<RadarTacticData[]>([]);
  const [selectedTacticId, setSelectedTacticId] = useState<string>('');

  useEffect(() => {
    Promise.all([
      fetch('/api/overview').then(res => res.ok ? res.json() : null).catch(() => null),
      fetch('/api/runs').then(res => res.ok ? res.json() : null).catch(() => null),
      fetch('/api/tactics').then(res => res.ok ? res.json() : null).catch(() => null),
    ]).then(([overviewData, runsData, tacticData]) => {
      if (overviewData) setMetrics(overviewData);
      else setOffline(true);
      if (runsData?.length) setRuns(runsData);
      if (Array.isArray(tacticData)) {
        setRadarTactics((tacticData as TacticApiRow[]).map(t => ({
          id: t.tactic_id,
          name: t.tactic_name,
          coverage: t.coverage_pct,
          threat: t.threat_pct ?? null,
          threatAvg: t.threat_avg_pct ?? null,
          threatDate: t.threat_groups_saved ?? null,
          coveredCount: t.covered,
          totalCount: t.total,
          techniques: (t.techniques || []).join(', '),
        })));
      }
    }).finally(() => setLoading(false));
  }, []);

  const selectedTactic = radarTactics.find(t => t.id === selectedTacticId) || radarTactics[0];
  const peaks = [...radarTactics].sort((a, b) => b.coverage - a.coverage).slice(0, 2);

  const cx = 200;
  const cy = 200;
  const maxR = 135;
  const levels = [0.25, 0.5, 0.75, 1.0];
  const numTactics = radarTactics.length;

  const getCoordinates = (value: number, index: number) => {
    const angle = (index * 2 * Math.PI) / numTactics - Math.PI / 2;
    const r = (maxR * value) / 100;
    return { x: cx + r * Math.cos(angle), y: cy + r * Math.sin(angle) };
  };

  const getLabelCoordinates = (index: number) => {
    const angle = (index * 2 * Math.PI) / numTactics - Math.PI / 2;
    const r = maxR + 32;
    return { x: cx + r * Math.cos(angle), y: cy + r * Math.sin(angle) };
  };

  const hasThreat = radarTactics.length > 0 && radarTactics.every(t => t.threat !== null);
  const threatPoints = radarTactics
    .map((t, i) => { const { x, y } = getCoordinates(t.threat ?? 0, i); return `${x},${y}`; })
    .join(' ');

  const coveragePoints = radarTactics
    .map((t, i) => { const { x, y } = getCoordinates(t.coverage, i); return `${x},${y}`; })
    .join(' ');

  return (
    <div className="w-full space-y-6">
      {/* Project header */}
      <div className="rounded-xl bg-brand-muted border border-brand-edge p-5 relative overflow-hidden">
        <div className="absolute inset-0 bg-gradient-to-br from-brand/5 to-transparent pointer-events-none" />
        <div className="relative">
          <h1 className="text-lg font-bold tracking-tight text-fg">
            Automated Threat-Informed Detection Engineering
          </h1>
          <p className="text-xs text-fg-secondary mt-1.5 leading-relaxed max-w-xl">
            Local LLM Sigma rule generation with multi-point synthetic log validation.{' '}
            {metrics.total_techniques} process creation techniques{radarTactics.length ? ` across ${radarTactics.length} MITRE ATT&CK tactics` : ''}, evaluated locally on Ollama.
          </p>
          {offline && (
            <p className="text-xs text-warn mt-1.5">The ATIDEP API is not reachable, so these numbers are a saved snapshot. Start it with: python dashboard/app.py</p>
          )}
          <div className="flex gap-2.5 mt-4">
            <button onClick={() => onNavigateTab('pipeline')}
              className="px-4 py-2 rounded-lg bg-brand hover:bg-brand-hover text-brand-fg text-xs font-semibold transition-all duration-150 cursor-pointer shadow-sm hover:shadow-md">
              Pipeline Studio
            </button>
            <button onClick={() => onNavigateTab('coverage')}
              className="px-4 py-2 rounded-lg bg-panel hover:bg-panel-hover border border-edge text-fg-secondary text-xs font-semibold transition-all duration-150 cursor-pointer">
              ATT&CK Coverage
            </button>
          </div>
        </div>
      </div>

      {/* KPI metrics */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 w-full">
        <MetricCard label="Techniques tracked" value={metrics.total_techniques} detail="Across sets 1, 2, and 3" className={loading ? 'animate-pulse' : ''} />
        <MetricCard label="Strict verified" value={metrics.covered} detail="One configuration passed all repeats" className={loading ? 'animate-pulse' : ''} />
        <MetricCard label="Coverage rate" value={`${metrics.coverage_pct}%`} detail="Of tracked techniques" className={loading ? 'animate-pulse' : ''} />
        <MetricCard label="Rules evaluated" value={metrics.total_rules_tested} detail="Local Ollama inference" className={loading ? 'animate-pulse' : ''} />
      </div>

      {/* Radar + Benchmark */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 w-full">
        <div className="lg:col-span-7 bg-panel p-5 rounded-2xl border border-edge">
          <div className="flex items-center justify-between pb-2.5 border-b border-subtle">
            <div>
              <h2 className="text-sm font-semibold text-fg">MITRE ATT&CK Tactic Coverage</h2>
              <p className="text-xs text-fg-muted">Share of each tactic's tracked techniques that are covered (coverage template definition)</p>
            </div>
          </div>

          {radarTactics.length < 3 || !selectedTactic ? (
            <div className="py-10 text-center text-xs text-fg-muted">
              {loading ? 'Loading tactic coverage...' : 'Tactic coverage is not available (API not reachable).'}
            </div>
          ) : (
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
            <div className="md:col-span-7 flex justify-center py-2">
              <svg viewBox="0 0 400 400" className="w-full max-w-[340px] select-none">
                {levels.map((level, lvlIdx) => {
                  const ringPoints = radarTactics
                    .map((_, i) => { const { x, y } = getCoordinates(level * 100, i); return `${x},${y}`; })
                    .join(' ');
                  return <polygon key={lvlIdx} points={ringPoints} fill="none" stroke="var(--edge)" strokeWidth="1" />;
                })}

                {radarTactics.map((_, i) => {
                  const angle = (i * 2 * Math.PI) / numTactics - Math.PI / 2;
                  return (
                    <line key={i} x1={cx} y1={cy}
                      x2={cx + maxR * Math.cos(angle)} y2={cy + maxR * Math.sin(angle)}
                      stroke="var(--edge)" strokeWidth="1" />
                  );
                })}

                <text x={cx + 3} y={cy - maxR * 0.25 - 2} fontSize="9" fill="var(--fg-muted)" fontFamily="monospace" textAnchor="start">25%</text>
                <text x={cx + 3} y={cy - maxR * 0.5 - 2} fontSize="9" fill="var(--fg-muted)" fontFamily="monospace" textAnchor="start">50%</text>
                <text x={cx + 3} y={cy - maxR * 0.75 - 2} fontSize="9" fill="var(--fg-muted)" fontFamily="monospace" textAnchor="start">75%</text>
                <text x={cx + 3} y={cy - 3} fontSize="9" fill="var(--fg-muted)" fontFamily="monospace" textAnchor="start">0%</text>

                {hasThreat && <polygon points={threatPoints} fill="var(--critical)" fillOpacity="0.14" stroke="var(--critical)" strokeWidth="1.5" strokeDasharray="4 3" />}
                <polygon points={coveragePoints} fill="var(--brand)" fillOpacity="0.18" stroke="var(--brand)" strokeWidth="1.5" />

                {radarTactics.map((t, i) => {
                  const { x, y } = getCoordinates(t.coverage, i);
                  const isSelected = selectedTactic.id === t.id;
                  return (
                    <g key={i} onClick={() => setSelectedTacticId(t.id)} className="cursor-pointer">
                      <circle cx={x} cy={y}
                        r={isSelected ? 5 : 3.5}
                        fill="var(--brand)"
                        stroke="var(--panel)" strokeWidth={isSelected ? 2 : 1.5} />
                    </g>
                  );
                })}

                {radarTactics.map((t, i) => {
                  const { x, y } = getLabelCoordinates(i);
                  const isSelected = selectedTactic.id === t.id;
                  return (
                    <text key={i} x={x} y={y}
                      fontSize="9" fontWeight={isSelected ? '700' : '500'}
                      fontFamily="var(--font-sans)"
                      fill={isSelected ? 'var(--brand)' : 'var(--fg-muted)'}
                      textAnchor="middle" dominantBaseline="middle"
                      onClick={() => setSelectedTacticId(t.id)}
                      className="cursor-pointer"
                      style={{ transition: 'fill 150ms' }}>
                      {shortTacticName[t.id] || t.id}
                    </text>
                  );
                })}
              </svg>
            </div>

            <div className="md:col-span-5 bg-panel-inset p-5 rounded-2xl border border-edge space-y-2.5">
              <div className="pb-2 border-b border-subtle">
                <div className="text-xs text-fg-muted">Selected tactic</div>
                <div className="text-sm font-semibold text-fg mt-0.5">
                  {selectedTactic.id} <span className="font-normal text-fg-secondary">({selectedTactic.name})</span>
                </div>
              </div>

              <div className="space-y-1.5 text-xs">
                <div className="flex justify-between items-center py-0.5">
                  <span className="text-fg-muted">Coverage</span>
                  <span className="font-mono font-semibold text-brand">{selectedTactic.coverage}%</span>
                </div>
                <div className="flex justify-between items-center py-0.5">
                  <span className="text-fg-muted">Techniques</span>
                  <span className="font-mono font-semibold text-fg">{selectedTactic.coveredCount}/{selectedTactic.totalCount}</span>
                </div>
                {selectedTactic.threatAvg !== null && (
                  <div className="flex justify-between items-center py-0.5" title={`Average share of the MITRE groups in the saved data (${selectedTactic.threatDate}) that use one of our tracked techniques in this tactic`}>
                    <span className="text-fg-muted">Threat usage</span>
                    <span className="font-mono font-semibold text-critical">{selectedTactic.threatAvg}% of groups</span>
                  </div>
                )}
                <div className="pt-1">
                  <div className="text-xs text-fg-muted mb-1">Techniques</div>
                  <div className="font-mono text-xs text-fg-secondary bg-panel p-2 rounded border border-edge break-words">
                    {selectedTactic.techniques}
                  </div>
                </div>
              </div>

              {hasThreat && (
                <div className="space-y-1 text-xs text-fg-secondary">
                  <div className="flex items-start gap-2"><span className="w-3 h-0.5 bg-brand shrink-0 mt-1.5" /> Our coverage: techniques with a PASS rule</div>
                  <div className="flex items-start gap-2"><span className="w-3 border-t-2 border-dashed border-critical shrink-0 mt-1.5" /> Threat usage: share of MITRE groups using our techniques here, scaled so the highest tactic is 100%</div>
                </div>
              )}
              <div className="text-xs text-fg-muted">
                Click any tactic on the radar to inspect. A technique can belong to more than one tactic.
              </div>
            </div>
          </div>
          )}

          <div className="pt-2.5 border-t border-subtle flex items-center justify-between text-xs text-fg-muted">
            <span>{peaks.length ? `Highest: ${peaks.map(p => `${p.name} (${p.coverage}%)`).join(', ')}` : ''}</span>
            <button onClick={() => onNavigateTab('coverage')}
              className="text-brand hover:text-brand-hover font-medium cursor-pointer">
              Open ATT&CK Matrix
            </button>
          </div>
        </div>

        {/* Set 3 Benchmark */}
        <div className="lg:col-span-5 bg-panel p-5 rounded-2xl border border-edge flex flex-col justify-between">
          <div>
            <div className="pb-2.5 border-b border-subtle">
              <h2 className="text-sm font-semibold text-fg">Set 3 Locked Test Results</h2>
              <p className="text-xs text-fg-muted">Strict pass rate across prompt revisions (60 trials each)</p>
            </div>

            <div className="py-4 space-y-3.5">
              {[
                { label: '14b (v3b)', tag: 'Primary', score: '57/60 (95.0%)', pct: 95, barClass: 'bg-brand' },
                { label: '7b (v3a)', tag: 'Comparison', score: '58/60 (96.7%)', pct: 96.7, barClass: 'bg-bar-secondary' },
                { label: '14b (v3a)', tag: 'Exploratory', score: '55/60 (91.7%)', pct: 91.7, barClass: 'bg-bar-tertiary' },
                { label: '14b (v1)', tag: 'Baseline', score: '47/60 (78.3%)', pct: 78.3, barClass: 'bg-edge-hover' },
                { label: '7b (v1)', tag: 'Baseline', score: '35/60 (58.3%)', pct: 58.3, barClass: 'bg-edge-hover' },
              ].map((m) => (
                <div key={m.label}>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-fg-secondary font-medium">
                      {m.label} {m.tag === 'Primary' && <span className="text-brand font-semibold">{m.tag}</span>}
                      {m.tag !== 'Primary' && <span className="text-fg-muted">{m.tag}</span>}
                    </span>
                    <span className="font-mono font-semibold text-fg">{m.score}</span>
                  </div>
                  <div className="w-full bg-panel-inset rounded-full h-2 overflow-hidden">
                    <div className={`${m.barClass} h-2 rounded-full transition-all duration-500`} style={{ width: `${m.pct}%` }}></div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="pt-2.5 border-t border-subtle text-xs text-fg-muted">
            Primary (14b v3b): 57/60 strict pass, zero syntax failures
          </div>
        </div>
      </div>

      {/* Runs table + Tactic coverage */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 w-full">
        <div className="lg:col-span-12 bg-panel rounded-2xl border border-edge overflow-hidden flex flex-col">
          <div className="p-3.5 border-b border-subtle flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-fg">Recent Evaluation Runs</h2>
              <p className="text-xs text-fg-muted">Model evaluation batches verified against the synthetic gate</p>
            </div>
            <button onClick={() => onNavigateTab('runs')}
              className="text-xs font-medium text-brand hover:text-brand-hover cursor-pointer">
              View all
            </button>
          </div>
          <div className="overflow-x-auto flex-1 w-full">
            <table className="w-full text-xs text-left">
              <thead>
                <tr className="bg-panel-inset border-b border-edge text-fg-muted font-medium">
                  <th className="py-2 px-3">Run</th>
                  <th className="py-2 px-3">Set</th>
                  <th className="py-2 px-3">Prompt</th>
                  <th className="py-2 px-3">Model</th>
                  <th className="py-2 px-3">Strict</th>
                  <th className="py-2 px-3">Errors</th>
                  <th className="py-2 px-3">Role</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-subtle">
                {[...runs].sort((a, b) => b.folder.localeCompare(a.folder)).slice(0, 5).map((r, i) => (
                  <tr key={i}
                    onClick={() => { if (onSelectRun) onSelectRun(r.folder); onNavigateTab('runs'); }}
                    className="hover:bg-panel-hover cursor-pointer transition-colors">
                    <td className="py-2 px-3 font-mono font-medium text-fg text-xs">{r.folder}</td>
                    <td className="py-2 px-3 text-fg-secondary">Set {r.set}</td>
                    <td className="py-2 px-3 text-brand font-medium">{r.prompt}</td>
                    <td className="py-2 px-3 text-fg-secondary truncate max-w-[120px]">{r.models.map(m => m.replace('qwen2.5-coder:', '')).join(', ')}</td>
                    <td className="py-2 px-3 font-mono font-medium text-fg">{r.strict_pass}/{r.total}</td>
                    <td className={`py-2 px-3 font-mono ${r.syntax_errors > 0 ? 'text-critical font-semibold' : 'text-fg-muted'}`}>{r.syntax_errors}</td>
                    <td className="py-2 px-3">
                      <span className={`px-1.5 py-0.5 rounded text-xs font-semibold border ${getRoleBadgeStyle(r.label)}`}>
                        {r.label}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
