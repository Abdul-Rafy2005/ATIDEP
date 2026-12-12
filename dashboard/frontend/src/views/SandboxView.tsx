import { useState } from 'react';
import { Box, Upload, Play, AlertTriangle } from 'lucide-react';
import { MetricCard } from '../components/ui/metric-card';
import { VerdictBadge } from '../components/ui/verdict-badge';

interface Result {
  name: string; sandbox: string; processes: number; api_calls: number;
  techniques: { technique: string; sources: string[] }[];
  api_hints: { technique: string; name: string; evidence: string[] }[];
  library_hits: { technique: string; rule_id: number; title: string; commands: string[] }[];
  yara: string;
  family: { family: string; score: number; unknown_api_share: number } | null;
  cape_family: { family: string; score: number; known_tokens: number; top3: [string, number][] } | null;
  pipeline: { items: { technique: string; verdict_v2: string; status: string; fires_on_report_line: boolean }[] } | null;
}

const SOURCE_LABEL: Record<string, string> = {
  library_rule: 'library rule fired', command: 'found in command', api_hint: 'API hint (not validated)',
};

export const SandboxView = () => {
  const [report, setReport] = useState<{ name: string; json: unknown } | null>(null);
  const [writeRules, setWriteRules] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<Result | null>(null);

  const pick = (f: File | undefined) => {
    if (!f) return;
    f.text().then(t => {
      try { setReport({ name: f.name, json: JSON.parse((t.charCodeAt(0) === 0xfeff ? t.slice(1) : t)) }); setError(null); }
      catch { setError('This file is not valid JSON.'); }
    });
  };

  const run = () => {
    if (!report) return;
    setBusy(true); setError(null); setResult(null);
    fetch('/api/fyp2/sandbox', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ report: report.json, name: report.name.replace(/\.json$/i, ''), write_rules: writeRules }),
    })
      .then(r => r.json())
      .then(d => { if (d.error) setError(d.error); else setResult(d); })
      .catch(e => setError(e.message || 'Request failed'))
      .finally(() => setBusy(false));
  };

  return (
    <div className="space-y-6">
      <div className="bg-panel p-3 rounded-2xl border border-edge">
        <h2 className="text-sm font-semibold text-fg flex items-center gap-2"><Box className="w-4 h-4 text-brand" />Sandbox Report</h2>
        <p className="text-xs text-fg-muted mt-0.5">
          Upload a CAPE or Cuckoo report (JSON). ATIDEP lists the techniques it shows, runs the ready library rules on its
          processes, writes and gates rules for its commands, builds a YARA rule from its network indicators, and gives the
          LSTM family guess. No sample is run here.
        </p>
      </div>

      <div className="bg-panel rounded-2xl border border-edge p-4 flex flex-wrap items-center gap-3">
        <label className="text-xs px-3 py-1.5 rounded-lg border border-edge bg-panel-inset text-fg flex items-center gap-1.5 cursor-pointer">
          <Upload className="w-3.5 h-3.5" />{report ? report.name : 'Upload report JSON'}
          <input type="file" accept=".json,application/json" className="hidden" onChange={e => pick(e.target.files?.[0])} />
        </label>
        <label className="text-xs text-fg flex items-center gap-1.5">
          <input type="checkbox" checked={writeRules} onChange={e => setWriteRules(e.target.checked)} />
          Write rules for the commands (fake:reference)
        </label>
        <button onClick={run} disabled={busy || !report}
          className="text-xs px-3 py-1.5 rounded-lg bg-brand text-background disabled:opacity-40 flex items-center gap-1.5">
          <Play className="w-3.5 h-3.5" />{busy ? 'Reading...' : 'Analyse'}
        </button>
      </div>

      {error && <div className="bg-critical-muted border border-critical-edge rounded-lg p-3 text-critical text-sm"><AlertTriangle className="w-4 h-4 inline mr-2" />{error}</div>}

      {result && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <MetricCard label="Techniques" value={result.techniques.length} detail={`${result.sandbox} report`} />
            <MetricCard label="Processes" value={result.processes} detail={`${result.api_calls} API calls`} />
            <MetricCard label="Library rules fired" value={result.library_hits.length} detail="ready rules only" />
            <MetricCard label="LSTM family guess" value={result.family ? result.family.family : 'n/a'}
              detail={result.family ? `score ${result.family.score.toFixed(2)}, a guess, not a verdict` : 'no trained model set (ATIDEP_LSTM_DIR)'} />
            <MetricCard label="Closest Avast-CTU family" value={result.cape_family ? result.cape_family.family : 'n/a'}
              detail={result.cape_family ? `score ${result.cape_family.score.toFixed(2)}; knows only 10 families, a guess` : 'no saved model, or too little known behaviour'} />
          </div>

          <div className="bg-panel rounded-2xl border border-edge overflow-hidden">
            <table className="w-full text-sm">
              <thead className="text-xs text-fg-muted"><tr><th className="text-left p-2">Technique</th><th className="text-left p-2">Evidence</th></tr></thead>
              <tbody>
                {result.techniques.map(t => (
                  <tr key={t.technique} className="border-t border-edge">
                    <td className="p-2 font-mono">{t.technique}</td>
                    <td className="p-2 text-xs text-fg-muted">{t.sources.map(s => SOURCE_LABEL[s] || s).join(', ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {result.pipeline && result.pipeline.items.length > 0 && (
            <div className="bg-panel rounded-2xl border border-edge overflow-hidden">
              <div className="text-xs font-semibold text-fg-muted p-3">Rules written for the sandbox commands</div>
              <table className="w-full text-sm">
                <thead className="text-xs text-fg-muted"><tr><th className="text-left p-2">Technique</th><th className="text-left p-2">Gate v2</th>
                  <th className="text-left p-2">Status</th><th className="text-left p-2">Fires on the sandbox command</th></tr></thead>
                <tbody>
                  {result.pipeline.items.map(i => (
                    <tr key={i.technique} className="border-t border-edge">
                      <td className="p-2 font-mono">{i.technique}</td>
                      <td className="p-2"><VerdictBadge verdict={i.verdict_v2} /></td>
                      <td className="p-2 text-xs">{i.status}</td>
                      <td className="p-2 text-xs">{i.fires_on_report_line ? 'yes' : 'no'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {result.yara && (
            <div className="bg-panel rounded-2xl border border-edge p-4">
              <div className="text-xs font-semibold text-fg-muted mb-2">YARA rule (network indicators and mutexes)</div>
              <pre className="text-xs font-mono bg-panel-inset border border-edge rounded-lg p-3 overflow-auto">{result.yara}</pre>
            </div>
          )}
        </>
      )}
    </div>
  );
};
