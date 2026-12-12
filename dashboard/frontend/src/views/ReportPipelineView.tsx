import { useState, Fragment } from 'react';
import { FileText, Upload, Play, AlertTriangle } from 'lucide-react';
import { VerdictBadge } from '../components/ui/verdict-badge';
import { MetricCard } from '../components/ui/metric-card';

interface Item {
  technique: string; command: string; context: string; verdict_v2: string; verdict_v1: string; status: string;
  robust: boolean; evasions_caught: number; fires_on_report_line: boolean; repaired: boolean; rule: string;
  library_id: number; library_version: number; new_in_library: boolean;
}
interface Rq2 { rules: number; syntax_ok: number; ready: number; broken_shipped_without_gate: number; broken_rate_without_gate: number | null; }

const STATUS_STYLE: Record<string, string> = {
  ready: 'text-pass bg-pass-muted border-pass-edge',
  quarantined: 'text-critical bg-critical-muted border-critical-edge',
};

export const ReportPipelineView = () => {
  const [text, setText] = useState('');
  const [pdf, setPdf] = useState<{ name: string; data: string } | null>(null);
  const [model, setModel] = useState('fake:reference');
  const [prompt, setPrompt] = useState('v4');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ items: Item[]; rq2: Rq2; model: string; prompt: string } | null>(null);
  const [open, setOpen] = useState<number | null>(null);

  const pickPdf = (f: File | undefined) => {
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => setPdf({ name: f.name, data: String(reader.result).split(',')[1] || '' });
    reader.readAsDataURL(f);
  };

  const run = () => {
    setBusy(true); setError(null); setResult(null); setOpen(null);
    fetch('/api/fyp2/pipeline', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model, prompt, ...(pdf ? { pdf_base64: pdf.data, name: pdf.name } : { text, name: 'pasted report' }) }),
    })
      .then(r => r.json())
      .then(d => { if (d.error) setError(d.error); else setResult(d); })
      .catch(e => setError(e.message || 'Request failed'))
      .finally(() => setBusy(false));
  };

  return (
    <div className="space-y-6">
      <div className="bg-panel p-3 rounded-2xl border border-edge">
        <h2 className="text-sm font-semibold text-fg flex items-center gap-2"><FileText className="w-4 h-4 text-brand" />Report to Rules</h2>
        <p className="text-xs text-fg-muted mt-0.5">
          A threat report (text or PDF) goes in. Every technique we have test logs for gets a rule from the model, gate v2 checks it,
          and it is stored in the rule library as ready or quarantined. fake:reference uses the SigmaHQ rule instead of a model.
        </p>
      </div>

      <div className="bg-panel rounded-2xl border border-edge p-4 space-y-3">
        <textarea value={text} onChange={e => { setText(e.target.value); setPdf(null); }} rows={8}
          placeholder="Paste the report text here, or upload a PDF"
          className="w-full text-sm bg-panel-inset border border-edge rounded-lg px-3 py-2 text-fg" />
        <div className="flex flex-wrap items-center gap-3">
          <label className="text-xs px-3 py-1.5 rounded-lg border border-edge bg-panel-inset text-fg flex items-center gap-1.5 cursor-pointer">
            <Upload className="w-3.5 h-3.5" />{pdf ? pdf.name : 'Upload PDF'}
            <input type="file" accept="application/pdf" className="hidden" onChange={e => pickPdf(e.target.files?.[0])} />
          </label>
          <select value={model} onChange={e => setModel(e.target.value)} className="text-xs bg-panel-inset border border-edge rounded-lg px-2 py-1.5 text-fg">
            <option value="fake:reference">fake:reference (no model)</option>
            <option value="qwen2.5-coder:14b">qwen2.5-coder:14b</option>
            <option value="qwen2.5-coder:7b">qwen2.5-coder:7b</option>
          </select>
          <select value={prompt} onChange={e => setPrompt(e.target.value)} className="text-xs bg-panel-inset border border-edge rounded-lg px-2 py-1.5 text-fg">
            {['v4', 'v3b', 'v3a'].map(p => <option key={p} value={p}>prompt {p}</option>)}
          </select>
          <button onClick={run} disabled={busy || (!text.trim() && !pdf)}
            className="text-xs px-3 py-1.5 rounded-lg bg-brand text-background disabled:opacity-40 flex items-center gap-1.5">
            <Play className="w-3.5 h-3.5" />{busy ? 'Running...' : 'Run pipeline'}
          </button>
        </div>
      </div>

      {error && <div className="bg-critical-muted border border-critical-edge rounded-lg p-3 text-critical text-sm"><AlertTriangle className="w-4 h-4 inline mr-2" />{error}</div>}

      {result && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <MetricCard label="Rules written" value={result.rq2.rules} detail={`${result.model}, prompt ${result.prompt}`} />
            <MetricCard label="Readable by pySigma" value={result.rq2.syntax_ok} detail="would ship with no gate" />
            <MetricCard label="Stopped by gate v2" value={result.rq2.broken_shipped_without_gate} detail="readable but failed the gate" />
            <MetricCard label="Ready" value={result.rq2.ready} detail="passed gate v2, stored as ready" />
          </div>
          <div className="bg-panel rounded-2xl border border-edge overflow-hidden">
            <table className="w-full text-sm">
              <thead className="text-xs text-fg-muted bg-panel">
                <tr><th className="text-left p-2">Technique</th><th className="text-left p-2">Command line</th><th className="text-left p-2">Gate v2</th>
                  <th className="text-left p-2">Fires on report line</th><th className="text-left p-2">Evasions</th><th className="text-left p-2">Status</th></tr>
              </thead>
              <tbody>
                {result.items.map((i, n) => (
                  <Fragment key={i.technique}>
                    <tr onClick={() => setOpen(open === n ? null : n)} className="border-t border-edge cursor-pointer hover:bg-panel-inset">
                      <td className="p-2 font-mono">{i.technique}</td>
                      <td className="p-2 font-mono text-xs text-fg-muted max-w-[380px] truncate" title={i.command}>
                        {i.context === 'template' && <span className="text-warn mr-1">[template]</span>}{i.command}
                      </td>
                      <td className="p-2"><VerdictBadge verdict={i.verdict_v2} /></td>
                      <td className="p-2 text-xs">{i.fires_on_report_line ? 'yes' : 'no'}</td>
                      <td className="p-2 text-xs tabular-nums">{i.evasions_caught}/3</td>
                      <td className="p-2"><span className={`text-xs px-1.5 py-0.5 rounded border ${STATUS_STYLE[i.status] || ''}`}>{i.status}</span></td>
                    </tr>
                    {open === n && (
                      <tr className="border-t border-edge">
                        <td colSpan={6} className="p-3">
                          <div className="text-xs text-fg-muted mb-1">
                            Library rule {i.library_id}, version {i.library_version}{i.new_in_library ? '' : ' (already stored)'}.
                            FYP-I gate: {i.verdict_v1}.{i.repaired ? ' First answer was not valid; this is the repair try.' : ''}
                          </div>
                          <pre className="text-xs font-mono bg-panel-inset border border-edge rounded-lg p-3 overflow-auto max-h-[300px]">{i.rule}</pre>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
            {result.items.length === 0 && <div className="p-6 text-center text-sm text-fg-muted">No supported technique was found in this report.</div>}
          </div>
        </>
      )}
    </div>
  );
};
