import { useState } from 'react';
import type { PipelineExecutionResult } from '../types';
import { Copy, Check, Sparkles, Server, RefreshCw, ChevronDown, ChevronUp, Fingerprint } from 'lucide-react';
import { getVerdictStyle } from '../components/ui/verdict-style';
import { VerdictBadge } from '../components/ui/verdict-badge';

// 'seen' is the verdict the pipeline gave on 3 December 2026 (qwen2.5-coder:14b, prompt v3b). Pasted text can differ.
const samples: Record<number, { title: string; text: string; tid: string; desc: string; seen?: string }> = {
  1: {
    seen: 'NOISY',
    title: 'APT29 Run Keys Persistence',
    tid: 'T1547.001',
    desc: 'reg.exe add HKCU\\Software\\...\\Run /v Updater',
    text: 'The threat actor achieved persistence by executing reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Updater /d C:\\Users\\student\\x.exe to start malware automatically upon user logon.'
  },
  2: {
    seen: 'TOO_NARROW',
    title: 'LSASS Credential Dumping',
    tid: 'T1003.001',
    desc: 'procdump.exe -ma lsass.exe lsass.dmp',
    text: 'During the credential access phase, the attacker ran procdump.exe -ma lsass.exe lsass.dmp to dump LSASS memory to disk.'
  },
  3: {
    seen: 'TOO_NARROW',
    title: 'SMB Admin Share Movement',
    tid: 'T1021.002',
    desc: 'net.exe use \\\\10.0.0.5\\C$ /user:admin',
    text: 'Lateral movement was observed when the attacker executed net.exe use \\\\10.0.0.5\\C$ /user:admin Passw0rd to mount an administrative share on 10.0.0.5. The payload (SHA256: 7b3a9f2e1d4c5a8b6e0f3d2c1a9b8e7f6d5c4a3b2e1f0d9c8b7a6f5e4d3c2b1a) was downloaded from hxxp://malware-c2.evil.xyz/stage2.bin and beaconed to 192.168.44.100.'
  },
  4: {
    seen: 'PASS',
    title: 'Privilege Check with whoami',
    tid: 'T1033',
    desc: 'whoami.exe /priv',
    text: 'After landing on the workstation, the attacker ran whoami.exe /priv to list the privileges of the current user.'
  },
  5: {
    seen: 'PASS',
    title: 'WMI Process Start',
    tid: 'T1047',
    desc: 'wmic.exe process call create "cmd.exe /c calc.exe"',
    text: 'The attacker started a new process through WMI with wmic.exe process call create "cmd.exe /c calc.exe".'
  },
  6: {
    seen: 'NOISY',
    title: 'Scheduled Task Persistence',
    tid: 'T1053.005',
    desc: 'schtasks.exe /create /tn Updater /tr ...\\x.exe',
    text: 'To keep access, the attacker created a scheduled task with schtasks.exe /create /tn Updater /tr C:\\Users\\student\\AppData\\Local\\Temp\\x.exe /sc once /st 12:00.'
  },
  7: {
    seen: 'TOO_NARROW',
    title: 'Local Account Creation',
    tid: 'T1136.001',
    desc: 'net.exe user hacker P@ssw0rd123 /add',
    text: 'The attacker added a local account with net.exe user hacker P@ssw0rd123 /add.'
  },
  8: {
    seen: 'TOO_NARROW',
    title: 'Stop Antivirus Service',
    tid: 'T1489',
    desc: 'net.exe stop "Windows Defender Antivirus Service"',
    text: 'Before encrypting files, the attacker ran net.exe stop "Windows Defender Antivirus Service".'
  },
  9: {
    seen: 'MISSED_SHOWN',
    title: 'ODBC Proxy Execution',
    tid: 'T1218.008',
    desc: 'odbcconf.exe /S /A {REGSVR ...\\payload.dll}',
    text: 'The attacker loaded a DLL through a trusted tool: odbcconf.exe /S /A {REGSVR C:\\Users\\student\\AppData\\Local\\Temp\\payload.dll}.'
  },
  10: {
    seen: 'MISSED_SHOWN',
    title: 'Domain Trust Discovery',
    tid: 'T1482',
    desc: 'dsquery.exe * -filter "(objectClass=trustedDomain)"',
    text: 'During the intrusion the attacker ran dsquery.exe * -filter "(objectClass=trustedDomain)" -attr * on the host.'
  }
};

interface TaxiiGroup {
  group: string;
  total: number;
  supported: number;
}

interface TaxiiTechnique {
  id: string;
  name: string;
  supported: boolean;
  set: number | null;
}

interface TaxiiIngestResult {
  source: string;
  group: string | null;
  total_techniques: number;
  supported_techniques: number;
  techniques: TaxiiTechnique[];
}

export const PipelineView = () => {
  const [reportText, setReportText] = useState<string>(samples[1].text);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [copied, setCopied] = useState<boolean>(false);

  // TAXII state
  const [taxiiExpanded, setTaxiiExpanded] = useState(false);
  const [taxiiStatus, setTaxiiStatus] = useState<'unknown' | 'checking' | 'connected' | 'unavailable'>('unknown');
  const [taxiiGroups, setTaxiiGroups] = useState<TaxiiGroup[]>([]);
  const [taxiiGroupsLoading, setTaxiiGroupsLoading] = useState(false);
  const [taxiiGroupFilter, setTaxiiGroupFilter] = useState('');
  const [taxiiIngestResult, setTaxiiIngestResult] = useState<TaxiiIngestResult | null>(null);
  const [taxiiIngestLoading, setTaxiiIngestLoading] = useState(false);
  const [taxiiRefreshing, setTaxiiRefreshing] = useState(false);
  const [taxiiRefreshMsg, setTaxiiRefreshMsg] = useState('');

  const checkTaxiiStatus = async () => {
    setTaxiiStatus('checking');
    try {
      const res = await fetch('/api/taxii/status');
      const data = await res.json();
      setTaxiiStatus(data.status === 'connected' ? 'connected' : 'unavailable');
    } catch {
      setTaxiiStatus('unavailable');
    }
  };

  const loadTaxiiGroups = async () => {
    setTaxiiGroupsLoading(true);
    try {
      const res = await fetch('/api/taxii/groups');
      if (res.ok) {
        const data = await res.json();
        setTaxiiGroups(data);
        setTaxiiStatus('connected');
      } else {
        setTaxiiStatus('unavailable');
      }
    } catch {
      setTaxiiStatus('unavailable');
    } finally {
      setTaxiiGroupsLoading(false);
    }
  };

  const ingestGroup = async (groupName: string) => {
    setTaxiiIngestLoading(true);
    setTaxiiIngestResult(null);
    try {
      const res = await fetch('/api/taxii/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ group: groupName }),
      });
      const data = await res.json().catch(() => null);
      if (res.ok && data) {
        setTaxiiIngestResult(data);
      } else {
        setTaxiiRefreshMsg(`Ingest failed: ${data?.error || `HTTP ${res.status}`}`);
      }
    } catch {
      setTaxiiRefreshMsg('Ingest failed: cannot reach the ATIDEP API');
    }
    finally { setTaxiiIngestLoading(false); }
  };

  const refreshLookup = async () => {
    setTaxiiRefreshing(true);
    setTaxiiRefreshMsg('');
    try {
      const res = await fetch('/api/taxii/refresh', { method: 'POST' });
      const data = await res.json();
      if (data.status === 'updated') {
        setTaxiiRefreshMsg(`Updated: ${data.total} techniques (${data.added} new, ${data.removed} removed)`);
      } else {
        setTaxiiRefreshMsg(`Failed: ${data.error}`);
      }
    } catch {
      setTaxiiRefreshMsg('Could not reach TAXII server');
    } finally {
      setTaxiiRefreshing(false);
    }
  };
  const [pipelineData, setPipelineData] = useState<PipelineExecutionResult | null>(null);
  const [pipelineError, setPipelineError] = useState<string>('');

  const handleCopyRule = () => {
    if (!pipelineData?.rule_yaml) return;
    navigator.clipboard.writeText(pipelineData.rule_yaml).catch(() => undefined);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const runPipeline = async () => {
    if (!reportText.trim()) return;
    setIsLoading(true);
    setPipelineError('');
    try {
      const res = await fetch('/api/pipeline/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: reportText })
      });
      const data = await res.json().catch(() => null);
      if (res.ok && data) {
        setPipelineData(data);
      } else {
        setPipelineData(null);
        setPipelineError(data?.error || `The pipeline API returned HTTP ${res.status}.`);
      }
    } catch {
      setPipelineData(null);
      setPipelineError('Cannot reach the ATIDEP API. Start it with: python dashboard/app.py');
    } finally {
      setIsLoading(false);
    }
  };

  const sourceLabel = (src?: string) =>
    src === 'llm' ? 'Drafted by local model' :
    src === 'sigmahq_reference' ? 'SigmaHQ reference rule (no model used)' : 'No rule';

  const stages = [
    { num: 1, title: 'Threat Ingestion', detail: 'Raw report narrative' },
    { num: 2, title: 'TTP Extraction', detail: 'ATT&CK mapping' },
    { num: 3, title: 'Rule Drafting', detail: 'Sigma YAML generation' },
    { num: 4, title: 'Gate Validation', detail: 'Synthetic log test' },
  ];

  return (
    <div className="space-y-6">
      {/* Stepper */}
      <div className="bg-panel p-3 rounded-2xl border border-edge">
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5 text-xs">
          {stages.map((s, i) => {
            const done = !isLoading && pipelineData !== null;
            const foundTechnique = pipelineData?.status !== 'no_technique';
            const active = isLoading ? (i === 1 || i === 2) : false;
            const completed = i === 0 || (done && (foundTechnique || i === 1));
            return (
              <div key={i} className={`flex items-center gap-2.5 p-2.5 rounded-lg border transition-all duration-200 ${
                active ? 'bg-brand-muted border-brand-edge text-fg animate-pulse' :
                completed ? 'bg-brand-muted border-brand-edge text-fg' :
                'bg-panel-inset border-edge text-fg-secondary'
              }`}>
                <div className={`w-5 h-5 rounded-full text-xs font-bold flex items-center justify-center shrink-0 transition-colors ${
                  completed || active ? 'bg-brand text-brand-fg' : 'bg-edge text-fg-muted'
                }`}>{completed && !active ? '✓' : s.num}</div>
                <div>
                  <div className="font-semibold text-xs">{s.title}</div>
                  <div className={`text-xs ${completed || active ? 'text-brand' : 'text-fg-muted'}`}>{s.detail}</div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Input + Output */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* Input */}
        <div className="lg:col-span-5 bg-panel p-5 rounded-2xl border border-edge flex flex-col justify-between">
          <div className="space-y-3">
            <div className="pb-2.5 border-b border-subtle">
              <span className="text-xs font-semibold text-fg">Threat Report Input</span>
              <span className="text-xs text-fg-muted ml-2">Step 1</span>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs text-fg-muted">Sample scenarios (the tag is the verdict seen on 3 December 2026):</div>
              <div className="space-y-1.5 max-h-80 overflow-y-auto pr-1">
              {Object.entries(samples).map(([key, s]) => (
                <button key={key} onClick={() => setReportText(s.text)}
                  className="w-full text-left p-2 rounded-md border border-edge bg-panel-inset hover:bg-panel-hover hover:border-edge-hover transition-colors text-xs text-fg cursor-pointer">
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-fg">{s.title}</span>
                    <span className="flex items-center gap-1.5">
                      {s.seen && <VerdictBadge verdict={s.seen} />}
                      <span className="text-xs font-mono text-brand bg-brand-muted px-1.5 py-0.5 rounded border border-brand-edge">{s.tid}</span>
                    </span>
                  </div>
                  <div className="text-xs text-fg-muted truncate mt-0.5">{s.desc}</div>
                </button>
              ))}
              </div>
            </div>

            <div>
              <label className="text-xs text-fg-muted mb-1 block">Report text (edit it or paste your own):</label>
              <textarea value={reportText} onChange={(e) => setReportText(e.target.value)}
                className="w-full h-52 bg-panel-inset border border-edge rounded-md p-3 text-xs font-mono text-fg focus:border-brand focus:outline-none focus-visible:ring-1 focus-visible:ring-brand/40 resize-none leading-relaxed"
                placeholder="Paste threat report text..." />
            </div>
          </div>

          <div className="pt-3 border-t border-subtle space-y-2">
            <button onClick={runPipeline} disabled={isLoading}
              className="w-full bg-brand hover:bg-brand-hover disabled:opacity-60 text-brand-fg font-semibold py-2.5 rounded-lg transition-all duration-150 text-xs flex items-center justify-center gap-2 cursor-pointer">
              <Sparkles className="w-3.5 h-3.5" />
              <span>{isLoading ? 'Running pipeline...' : 'Execute Pipeline'}</span>
            </button>
            <div className="text-xs text-fg-muted text-center">
              Program-name matching | Frozen model and prompt via Ollama | pySigma gate
            </div>
          </div>
        </div>

        {/* Output */}
        <div className="lg:col-span-7 space-y-3 flex flex-col">
          {pipelineError && (
            <div className="p-3.5 rounded-lg border text-xs bg-critical-muted text-critical border-critical-edge">
              <div className="font-semibold">Pipeline failed</div>
              <div className="mt-1">{pipelineError}</div>
            </div>
          )}
          {!pipelineData && !pipelineError && (
            <div className="flex-1 flex items-center justify-center p-6 rounded-lg border border-dashed border-edge text-xs text-fg-muted text-center">
              {isLoading ? 'Running the pipeline. Drafting with the local model can take 10 to 60 seconds.' : 'Choose a sample or paste a report, then press Execute Pipeline.'}
            </div>
          )}
          {pipelineData && (<>
          {/* Extraction */}
          <div className="bg-panel p-5 rounded-2xl border border-edge">
            <div className="flex items-center justify-between pb-2 mb-2 border-b border-subtle">
              <div className="flex items-center gap-2">
                <span className="w-5 h-5 rounded-full bg-brand text-brand-fg text-xs flex items-center justify-center font-bold">2</span>
                <h3 className="text-xs font-semibold text-fg">Technique Extraction</h3>
              </div>
              <span className="text-xs text-fg-muted">{pipelineData.extract_time}s</span>
            </div>
            {pipelineData.status === 'no_technique' ? (
              <div className="p-2.5 rounded-md border text-xs bg-narrow-muted text-narrow border-narrow-edge">
                <div className="font-semibold">No supported technique found</div>
                <div className="text-xs mt-1 opacity-90">{pipelineData.verdict_explanation}</div>
              </div>
            ) : (
            <div className="space-y-1 p-2.5 rounded-md bg-panel-inset border border-edge text-xs font-mono">
              <div>
                <span className="text-fg-muted font-sans">Technique:</span>{' '}
                <span className="text-brand font-medium">{pipelineData.technique_id}</span> ({pipelineData.technique_name})
              </div>
              <div>
                <span className="text-fg-muted font-sans">Process:</span>{' '}
                <span className="text-fg font-medium">{pipelineData.process_image}</span>
              </div>
              <div>
                <span className="text-fg-muted font-sans">Command:</span>{' '}
                <span className="text-fg font-medium select-all break-all">{pipelineData.extracted_command}</span>
              </div>
            </div>
            )}
          </div>

          {/* IOC Extraction */}
          {pipelineData.iocs && (pipelineData.iocs.ipv4.length > 0 || pipelineData.iocs.domains.length > 0 || pipelineData.iocs.urls.length > 0 || pipelineData.iocs.hashes.length > 0) && (
            <div className="bg-panel p-5 rounded-2xl border border-edge">
              <div className="flex items-center justify-between pb-2 mb-2 border-b border-subtle">
                <div className="flex items-center gap-2">
                  <Fingerprint className="w-4 h-4 text-brand" />
                  <h3 className="text-xs font-semibold text-fg">Extracted IOCs</h3>
                </div>
                <span className="text-xs text-fg-muted">
                  {(pipelineData.iocs.ipv4.length + pipelineData.iocs.domains.length + pipelineData.iocs.urls.length + pipelineData.iocs.hashes.length)} indicators
                </span>
              </div>
              <div className="grid grid-cols-2 gap-2 text-xs">
                {pipelineData.iocs.ipv4.length > 0 && (
                  <div className="p-2 rounded-md bg-panel-inset border border-edge">
                    <div className="text-xs text-fg-muted font-semibold uppercase tracking-wider mb-1">IPv4 Addresses</div>
                    {pipelineData.iocs.ipv4.map(ip => (
                      <div key={ip} className="font-mono text-fg select-all">{ip}</div>
                    ))}
                  </div>
                )}
                {pipelineData.iocs.domains.length > 0 && (
                  <div className="p-2 rounded-md bg-panel-inset border border-edge">
                    <div className="text-xs text-fg-muted font-semibold uppercase tracking-wider mb-1">Domains</div>
                    {pipelineData.iocs.domains.map(d => (
                      <div key={d} className="font-mono text-fg select-all">{d}</div>
                    ))}
                  </div>
                )}
                {pipelineData.iocs.urls.length > 0 && (
                  <div className="col-span-2 p-2 rounded-md bg-panel-inset border border-edge">
                    <div className="text-xs text-fg-muted font-semibold uppercase tracking-wider mb-1">URLs</div>
                    {pipelineData.iocs.urls.map(u => (
                      <div key={u} className="font-mono text-fg select-all break-all">{u}</div>
                    ))}
                  </div>
                )}
                {pipelineData.iocs.hashes.length > 0 && (
                  <div className="col-span-2 p-2 rounded-md bg-panel-inset border border-edge">
                    <div className="text-xs text-fg-muted font-semibold uppercase tracking-wider mb-1">File Hashes</div>
                    {pipelineData.iocs.hashes.map(h => (
                      <div key={h.value} className="flex items-center gap-2">
                        <span className="text-xs px-1 py-0.5 rounded bg-brand-muted text-brand border border-brand-edge font-semibold uppercase">{h.type}</span>
                        <span className="font-mono text-fg select-all break-all">{h.value}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {pipelineData.status !== 'no_technique' && (<>
          {/* Generated rule */}
          <div className="bg-panel p-5 rounded-2xl border border-edge">
            <div className="flex items-center justify-between pb-2 mb-2 border-b border-subtle">
              <div className="flex items-center gap-2">
                <span className="w-5 h-5 rounded-full bg-brand text-brand-fg text-xs flex items-center justify-center font-bold">3</span>
                <h3 className="text-xs font-semibold text-fg">
                  {pipelineData.rule_source === 'llm' ? 'Generated Sigma Rule' : 'Sigma Rule'}
                </h3>
                <span className={`text-xs px-1.5 py-0.5 rounded border font-medium ${
                  pipelineData.rule_source === 'llm' ? 'bg-brand-muted text-brand border-brand-edge' : 'bg-narrow-muted text-narrow border-narrow-edge'
                }`}>{sourceLabel(pipelineData.rule_source)}</span>
              </div>
              <div className="flex items-center gap-2.5">
                <span className="text-xs text-fg-muted">{pipelineData.model}{pipelineData.gen_time ? ` | ${pipelineData.gen_time}s` : ''}</span>
                <button onClick={handleCopyRule}
                  className="px-2 py-0.5 rounded-md bg-panel-inset hover:bg-panel-hover border border-edge text-xs font-medium text-fg-secondary flex items-center gap-1 cursor-pointer">
                  {copied ? <Check className="w-3 h-3 text-pass" /> : <Copy className="w-3 h-3" />}
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            </div>
            <pre className="bg-code-bg p-5 rounded-lg text-code-fg text-xs font-mono overflow-x-auto select-all leading-relaxed min-h-[340px] border border-code-edge">
              {pipelineData.rule_yaml}
            </pre>
          </div>

          {/* Validation */}
          <div className="bg-panel p-5 rounded-2xl border border-edge">
            <div className="flex items-center justify-between pb-2 mb-2 border-b border-subtle">
              <div className="flex items-center gap-2">
                <span className="w-5 h-5 rounded-full bg-brand text-brand-fg text-xs flex items-center justify-center font-bold">4</span>
                <h3 className="text-xs font-semibold text-fg">Gate Validation</h3>
              </div>
              <span className={`text-xs font-mono font-semibold px-2 py-0.5 rounded border ${getVerdictStyle(pipelineData.verdict)}`}>
                {pipelineData.verdict}
              </span>
            </div>
            <div className={`p-2.5 rounded-md border text-xs ${getVerdictStyle(pipelineData.verdict)}`}>
              <div className="font-semibold">Verdict: {pipelineData.verdict}</div>
              <div className="text-xs mt-1 opacity-80">{pipelineData.verdict_explanation}</div>
            </div>
          </div>
          </>)}
          </>)}
        </div>
      </div>

      {/* STIX/TAXII Ingestion */}
      <div className="bg-panel rounded-2xl border border-edge">
        <button onClick={() => { setTaxiiExpanded(!taxiiExpanded); if (!taxiiExpanded && taxiiStatus === 'unknown') checkTaxiiStatus(); }}
          className="w-full flex items-center justify-between p-5 text-left cursor-pointer">
          <div className="flex items-center gap-2">
            <Server className="w-4 h-4 text-brand" />
            <span className="text-xs font-semibold text-fg">STIX/TAXII Structured Ingestion</span>
            <span className={`text-xs px-1.5 py-0.5 rounded border font-medium ${
              taxiiStatus === 'connected' ? 'bg-pass-muted text-pass border-pass-edge' :
              taxiiStatus === 'unavailable' ? 'bg-critical-muted text-critical border-critical-edge' :
              taxiiStatus === 'checking' ? 'bg-brand-muted text-brand border-brand-edge animate-pulse' :
              'bg-panel-inset text-fg-muted border-edge'
            }`}>
              {taxiiStatus === 'connected' ? 'Connected' :
               taxiiStatus === 'unavailable' ? 'Offline' :
               taxiiStatus === 'checking' ? 'Checking...' : 'Not checked'}
            </span>
          </div>
          {taxiiExpanded ? <ChevronUp className="w-4 h-4 text-fg-muted" /> : <ChevronDown className="w-4 h-4 text-fg-muted" />}
        </button>

        {taxiiExpanded && (
          <div className="px-3.5 pb-3.5 space-y-3 border-t border-edge pt-3">
            {/* Actions row */}
            <div className="flex flex-wrap items-center gap-2">
              <button onClick={loadTaxiiGroups} disabled={taxiiGroupsLoading}
                className="px-3 py-1.5 bg-brand hover:bg-brand-hover disabled:opacity-60 text-brand-fg font-semibold rounded-lg text-xs flex items-center gap-1.5 cursor-pointer transition-colors">
                <Server className="w-3 h-3" />
                {taxiiGroupsLoading ? 'Loading groups...' : 'Load Threat Groups'}
              </button>
              <button onClick={refreshLookup} disabled={taxiiRefreshing}
                className="px-3 py-1.5 bg-panel-inset hover:bg-panel-hover border border-edge text-fg-secondary font-medium rounded-lg text-xs flex items-center gap-1.5 cursor-pointer transition-colors">
                <RefreshCw className={`w-3 h-3 ${taxiiRefreshing ? 'animate-spin' : ''}`} />
                {taxiiRefreshing ? 'Refreshing...' : 'Refresh ATT&CK Lookup'}
              </button>
              {taxiiRefreshMsg && (
                <span className="text-xs text-fg-muted">{taxiiRefreshMsg}</span>
              )}
            </div>

            {/* Groups table */}
            {taxiiGroups.length > 0 && (
              <div className="space-y-2">
                <div className="flex items-center gap-2">
                  <input type="text" value={taxiiGroupFilter} onChange={e => setTaxiiGroupFilter(e.target.value)}
                    placeholder="Filter groups..."
                    className="bg-panel-inset border border-edge rounded-md px-2 py-1 text-xs text-fg focus:border-brand focus:outline-none w-48" />
                  <span className="text-xs text-fg-muted">{taxiiGroups.length} groups from MITRE ATT&CK</span>
                </div>
                <div className="max-h-[200px] overflow-y-auto rounded-lg border border-edge">
                  <table className="w-full text-xs">
                    <thead className="bg-panel-inset sticky top-0">
                      <tr className="border-b border-edge">
                        <th className="text-left px-2.5 py-1.5 text-fg-muted font-medium">Threat Group</th>
                        <th className="text-right px-2.5 py-1.5 text-fg-muted font-medium">ATT&CK</th>
                        <th className="text-right px-2.5 py-1.5 text-fg-muted font-medium">Supported</th>
                        <th className="px-2.5 py-1.5"></th>
                      </tr>
                    </thead>
                    <tbody>
                      {taxiiGroups
                        .filter(g => !taxiiGroupFilter || g.group.toLowerCase().includes(taxiiGroupFilter.toLowerCase()))
                        .slice(0, 50)
                        .map(g => (
                        <tr key={g.group} className="border-b border-edge last:border-0 hover:bg-panel-hover transition-colors">
                          <td className="px-2.5 py-1.5 font-medium text-fg">{g.group}</td>
                          <td className="px-2.5 py-1.5 text-right text-fg-secondary font-mono">{g.total}</td>
                          <td className="px-2.5 py-1.5 text-right font-mono">
                            <span className={g.supported > 0 ? 'text-pass font-semibold' : 'text-fg-muted'}>{g.supported}</span>
                          </td>
                          <td className="px-2.5 py-1.5 text-right">
                            {g.supported > 0 && (
                              <button onClick={() => ingestGroup(g.group)}
                                className="px-2 py-0.5 bg-brand-muted hover:bg-brand text-brand hover:text-brand-fg border border-brand-edge rounded text-xs font-semibold cursor-pointer transition-colors">
                                Ingest
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Ingest result */}
            {taxiiIngestLoading && (
              <div className="text-xs text-brand animate-pulse">Fetching group techniques from TAXII...</div>
            )}
            {taxiiIngestResult && (
              <div className="space-y-2">
                <div className="flex items-center gap-2 text-xs">
                  <span className="font-semibold text-fg">{taxiiIngestResult.group}</span>
                  <span className="text-fg-muted">
                    {taxiiIngestResult.total_techniques} techniques from ATT&CK,{' '}
                    <span className="text-pass font-semibold">{taxiiIngestResult.supported_techniques}</span> supported by our pipeline
                  </span>
                  <span className={`text-xs px-1.5 py-0.5 rounded border font-medium ${
                    taxiiIngestResult.source === 'taxii' ? 'bg-pass-muted text-pass border-pass-edge' : 'bg-narrow-muted text-narrow border-narrow-edge'
                  }`}>
                    {taxiiIngestResult.source === 'taxii' ? 'TAXII' : 'Local fallback'}
                  </span>
                </div>
                <div className="max-h-[180px] overflow-y-auto rounded-lg border border-edge">
                  <table className="w-full text-xs">
                    <thead className="bg-panel-inset sticky top-0">
                      <tr className="border-b border-edge">
                        <th className="text-left px-2.5 py-1.5 text-fg-muted font-medium">Technique</th>
                        <th className="text-left px-2.5 py-1.5 text-fg-muted font-medium">Name</th>
                        <th className="text-center px-2.5 py-1.5 text-fg-muted font-medium">Set</th>
                        <th className="text-center px-2.5 py-1.5 text-fg-muted font-medium">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {taxiiIngestResult.techniques.map(t => (
                        <tr key={t.id} className={`border-b border-edge last:border-0 ${t.supported ? '' : 'opacity-50'}`}>
                          <td className="px-2.5 py-1.5 font-mono font-semibold text-brand">{t.id}</td>
                          <td className="px-2.5 py-1.5 text-fg-secondary truncate max-w-[200px]" title={t.name}>{t.name}</td>
                          <td className="px-2.5 py-1.5 text-center">
                            {t.set ? <span className="text-xs px-1 rounded bg-panel-inset border border-edge text-fg-muted font-mono">S{t.set}</span> : <span className="text-fg-muted">-</span>}
                          </td>
                          <td className="px-2.5 py-1.5 text-center">
                            <span className={`inline-flex items-center px-1.5 py-0.5 rounded text-[9px] font-semibold border ${
                              t.supported ? 'bg-brand-muted text-brand border-brand-edge' : 'bg-panel-inset text-fg-muted border-edge'
                            }`}>{t.supported ? 'HAS LOGS' : 'NO LOGS'}</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            <p className="text-xs text-fg-muted leading-relaxed">
              Pulls threat group profiles from MITRE's ATT&CK TAXII 2.1 server.
              Shows which of their techniques our pipeline has synthetic logs for.
              The local ATT&CK lookup is the fallback when the server is unreachable.
            </p>
          </div>
        )}
      </div>
    </div>
  );
};
