import { useState, useEffect, useCallback } from 'react';
import type { GateTestResult } from '../types';
import { Play, Copy, Check, Terminal, Download, FileCode } from 'lucide-react';
import { getVerdictStyle } from '../components/ui/verdict-style';

const SET_OPTIONS: { value: string; label: string }[] = [
  { value: '1', label: 'Set 1, process creation (12)' },
  { value: '2', label: 'Set 2, process creation (12)' },
  { value: '3', label: 'Set 3, process creation (20)' },
  { value: 'registry', label: 'Registry (8)' },
  { value: 'file', label: 'File creation (8)' },
  { value: 'network', label: 'Network connection (8)' },
];

const samples: Record<string, { set: string; technique: string; rule: string; name: string }> = {
  pass: {
    name: 'Passing (T1615)',
    set: '3',
    technique: 'T1615',
    rule: `title: Gpresult Used To Inspect Group Policy Settings
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\gpresult.exe'
        CommandLine|contains|windash|all:
            - '/z'
            - '/user'
    condition: selection
level: low
tags:
    - attack.discovery
    - attack.t1615`
  },
  narrow: {
    name: 'Too Narrow (T1564.004)',
    set: '3',
    technique: 'T1564.004',
    rule: `title: Printer Backup Creation Using PrintBrm
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\PrintBrm.exe'
        CommandLine|contains: ' -b -f '
    condition: selection
level: high`
  },
  syntax: {
    name: 'Syntax Error (T1529)',
    set: '3',
    technique: 'T1529',
    rule: `title: System Shutdown Or Restart Via Shutdown Command
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains|all:
            windash:
                - '/r'
                - '/t'
    condition: selection
level: medium`
  },
  noisy: {
    name: 'Noisy (T1547.001)',
    set: '1',
    technique: 'T1547.001',
    rule: `title: Overly Broad Reg Add
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\reg.exe'
        CommandLine|contains: 'add'
    condition: selection
level: low`
  }
};

interface GateValidatorViewProps {
  initialData?: {
    techniqueId?: string;
    set?: number | string;
    ruleYaml?: string;
  } | null;
}

const NOT_RUN: GateTestResult = {
  verdict: 'NOT_RUN',
  reason: 'Run the gate to test this rule.',
  syntax_ok: false,
  fires_shown: false,
  fires_variant: false,
  fires_benign: false,
};

const errorResult = (reason: string): GateTestResult => ({ ...NOT_RUN, verdict: 'ERROR', reason });

export const GateValidatorView = ({ initialData }: GateValidatorViewProps = {}) => {
  const fromCoverage = Boolean(initialData?.techniqueId);
  const [ruleYaml, setRuleYaml] = useState<string>(initialData?.ruleYaml || samples.pass.rule);
  const [selectedSet, setSelectedSet] = useState<string>(String(initialData?.set ?? samples.pass.set));
  const [techniqueId, setTechniqueId] = useState<string>(initialData?.techniqueId || samples.pass.technique);
  const [setTechniques, setSetTechniques] = useState<Record<string, string[]>>({});
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [copied, setCopied] = useState<boolean>(false);
  const [result, setResult] = useState<GateTestResult>(NOT_RUN);
  const [exportFormat, setExportFormat] = useState<string>('splunk');
  const [exportResult, setExportResult] = useState<string>('');
  const [exportLoading, setExportLoading] = useState<boolean>(false);
  const [exportCopied, setExportCopied] = useState<boolean>(false);

  // The rule's own attack tag (for example attack.t1547.001). If it differs from the technique
  // being tested, the gate uses the wrong attack lines and the verdict is misleading.
  const tagMatch = ruleYaml.match(/attack\.(t\d{4}(?:\.\d{3})?)/i);
  const ruleTechnique = tagMatch ? tagMatch[1].toUpperCase() : '';
  const techniqueMismatch = Boolean(ruleTechnique) && ruleTechnique !== techniqueId.trim().toUpperCase();
  const useRuleTechnique = () => {
    const setKey = Object.keys(setTechniques).find(k => (setTechniques[k] || []).includes(ruleTechnique));
    if (setKey) setSelectedSet(setKey);
    setTechniqueId(ruleTechnique);
  };

  const runValidation = useCallback(async (yaml: string, setKey: string, tech: string) => {
    setIsLoading(true);
    try {
      const res = await fetch('/api/gate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rule_yaml: yaml, set: setKey, technique: tech.trim() })
      });
      const data = await res.json().catch(() => null);
      if (res.ok && data) {
        setResult(data);
      } else {
        setResult(errorResult(data?.error || `The gate API returned HTTP ${res.status}.`));
      }
    } catch {
      setResult(errorResult('Cannot reach the ATIDEP API. Start it with: python dashboard/app.py'));
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    fetch('/api/sets')
      .then(r => (r.ok ? r.json() : {}))
      .then(setSetTechniques)
      .catch(() => setSetTechniques({}));
  }, []);

  // Coming from the Coverage Matrix: test the chosen rule straight away.
  useEffect(() => {
    if (fromCoverage && initialData?.techniqueId) {
      const run = async () => runValidation(
        initialData.ruleYaml || samples.pass.rule,
        String(initialData.set ?? '1'),
        initialData.techniqueId as string,
      );
      run();
    }
  }, [fromCoverage, initialData, runValidation]);

  const loadSample = (key: string) => {
    const s = samples[key];
    if (!s) return;
    setRuleYaml(s.rule);
    setSelectedSet(s.set);
    setTechniqueId(s.technique);
    runValidation(s.rule, s.set, s.technique);
  };

  const handleCopy = () => {
    navigator.clipboard.writeText(ruleYaml).catch(() => undefined);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const hasRun = result.verdict !== 'NOT_RUN' && result.verdict !== 'ERROR';
  const checkItems = [
    { label: '1. pySigma SQL translation', pass: result.syntax_ok, passText: 'PASS', failText: 'FAIL' },
    { label: '2. Catches shown attack line', pass: result.fires_shown, passText: 'CAUGHT', failText: 'MISSED' },
    { label: '3. Catches hidden variant', pass: result.fires_variant, passText: 'CAUGHT', failText: 'TOO_NARROW' },
    { label: '4. Quiet on benign command', pass: !result.fires_benign, passText: 'QUIET', failText: 'NOISY' },
  ];

  return (
    <div className="space-y-6">
      {/* Top bar */}
      <div className="bg-panel p-3 rounded-2xl border border-edge flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-fg">Validation Gate Workbench</h2>
          <p className="text-xs text-fg-muted">Test Sigma rules with pySigma on synthetic Sysmon events: process creation, registry, file creation and network connection</p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs text-fg-muted mr-1">Samples:</span>
          {Object.entries(samples).map(([key, s]) => (
            <button key={key} onClick={() => loadSample(key)}
              className="px-2 py-1 rounded-md bg-panel-inset hover:bg-panel-hover border border-edge text-xs font-medium text-fg-secondary transition-colors cursor-pointer">
              {s.name}
            </button>
          ))}
        </div>
      </div>

      {/* Editor + Validator */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-stretch min-h-[600px]">
        {/* YAML Editor */}
        <div className="bg-panel p-5 rounded-2xl border border-edge flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between pb-2.5 mb-2.5 border-b border-subtle">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-brand" />
                <span className="text-xs font-semibold text-fg">Detection Logic Editor</span>
                <span className="text-xs text-fg-muted">(Sigma YAML)</span>
              </div>
              <div className="flex items-center gap-2">
                <button onClick={handleCopy}
                  className="px-2 py-1 text-xs font-medium text-fg-secondary hover:text-fg bg-panel-inset rounded-md border border-edge flex items-center gap-1 cursor-pointer">
                  {copied ? <Check className="w-3 h-3 text-pass" /> : <Copy className="w-3 h-3" />}
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </button>
                <button onClick={() => setRuleYaml('')}
                  className="px-2 py-1 text-xs text-fg-muted hover:text-fg-secondary cursor-pointer">
                  Clear
                </button>
              </div>
            </div>

            <textarea value={ruleYaml} onChange={(e) => setRuleYaml(e.target.value)}
              className="w-full h-[460px] bg-code-bg border border-code-edge rounded-lg p-5 text-xs font-mono text-code-fg focus:border-brand focus:outline-none focus-visible:ring-1 focus-visible:ring-brand/40 resize-none leading-relaxed placeholder:text-code-muted"
              placeholder="Paste or write Sigma detection rule YAML..." />
          </div>

          <div className="pt-2.5 border-t border-subtle flex items-center justify-between text-xs text-fg-muted font-mono">
            <span>UTF-8 YAML</span>
            <span>pySigma 2.x</span>
          </div>
        </div>

        {/* Validator */}
        <div className="bg-panel p-5 rounded-2xl border border-edge flex flex-col justify-between space-y-3">
          <div className="space-y-3">
            <div className="flex items-center justify-between pb-2.5 border-b border-subtle">
              <h3 className="text-xs font-semibold text-fg">Test Parameters</h3>
              <span className="text-xs text-brand bg-brand-muted px-2 py-0.5 rounded-md border border-brand-edge font-medium">
                pySigma SQLite
              </span>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="text-xs text-fg-muted mb-1 block">Test set</label>
                <select value={selectedSet} onChange={(e) => setSelectedSet(e.target.value)}
                  className="w-full bg-panel-inset border border-edge rounded-md px-2 py-1.5 text-xs text-fg font-medium focus:border-brand focus:outline-none">
                  {SET_OPTIONS.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
                </select>
              </div>
              <div>
                <label className="text-xs text-fg-muted mb-1 block">Technique</label>
                <input type="text" value={techniqueId} onChange={(e) => setTechniqueId(e.target.value)}
                  list="gate-technique-options"
                  className="w-full bg-panel-inset border border-edge rounded-md px-2 py-1.5 text-xs text-fg font-mono font-medium focus:border-brand focus:outline-none" />
                <datalist id="gate-technique-options">
                  {(setTechniques[selectedSet] || []).map(t => <option key={t} value={t} />)}
                </datalist>
              </div>
            </div>

            {techniqueMismatch && (
              <div className="p-3 rounded-lg border border-narrow-edge bg-narrow-muted text-narrow text-xs flex flex-wrap items-center justify-between gap-2">
                <span>This rule is tagged {ruleTechnique}, but you are testing it against {techniqueId || 'no technique'}. The verdict will be for the wrong attack lines.</span>
                <button onClick={useRuleTechnique}
                  className="px-2.5 py-1 rounded-md border border-narrow-edge font-semibold hover:bg-panel-hover cursor-pointer">
                  Use {ruleTechnique}
                </button>
              </div>
            )}

            <button onClick={() => runValidation(ruleYaml, selectedSet, techniqueId)} disabled={isLoading || !ruleYaml.trim() || !techniqueId.trim()}
              className="w-full bg-brand hover:bg-brand-hover disabled:opacity-60 text-brand-fg font-semibold py-2.5 rounded-lg transition-all duration-150 text-xs flex items-center justify-center gap-2 cursor-pointer">
              <Play className="w-3.5 h-3.5" />
              <span>{isLoading ? 'Evaluating...' : 'Run Validation Gate'}</span>
            </button>

            {/* Checklist */}
            <div className="space-y-1.5">
              <div className="text-xs font-medium text-fg-secondary">Multi-point functional checklist</div>
              <div className="space-y-1.5 bg-panel-inset p-3 rounded-2xl border border-edge text-xs">
                {checkItems.map((item, i) => (
                  <div key={i} className={`flex items-center justify-between p-2 rounded-md border transition-colors ${
                    !hasRun ? 'bg-panel text-fg-muted border-edge' :
                    item.pass ? 'bg-pass-muted text-pass border-pass-edge' : 'bg-critical-muted text-critical border-critical-edge'
                  }`}>
                    <span className="font-medium flex items-center gap-2">
                      <span className={`w-4 h-4 rounded-full flex items-center justify-center text-xs font-bold shrink-0 ${
                        !hasRun ? 'bg-edge text-fg-muted' :
                        item.pass ? 'bg-pass text-pass-muted' : 'bg-critical text-critical-muted'
                      }`}>{!hasRun ? '-' : item.pass ? '✓' : '✗'}</span>
                      {item.label}
                    </span>
                    <span className="font-mono font-semibold text-xs">{!hasRun ? 'NOT RUN' : item.pass ? item.passText : item.failText}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Verdict */}
            <div className={`p-3.5 rounded-lg border text-center font-mono font-bold text-lg tracking-wide ${getVerdictStyle(result.verdict)}`}>
              {result.verdict === 'NOT_RUN' ? 'NOT RUN' : result.verdict}
            </div>
            <div className="text-xs text-fg-secondary text-center italic">
              {result.reason}
            </div>

            {/* Export Panel */}
            <div className="pt-3 border-t border-subtle space-y-2">
              <div className="flex items-center gap-2">
                <FileCode className="w-3.5 h-3.5 text-brand" />
                <span className="text-xs font-semibold text-fg">Export Rule</span>
              </div>
              <div className="flex items-center gap-2">
                <select value={exportFormat} onChange={(e) => setExportFormat(e.target.value)}
                  className="flex-1 bg-panel-inset border border-edge rounded-md px-2 py-1.5 text-xs text-fg font-medium focus:border-brand focus:outline-none">
                  <option value="splunk">Splunk SPL</option>
                  <option value="kql">Microsoft Defender KQL</option>
                  <option value="eql">Elastic EQL</option>
                  <option value="yara">YARA</option>
                  <option value="sqlite">SQLite (gate query)</option>
                  <option value="sigma">Sigma YAML (original)</option>
                </select>
                <button onClick={async () => {
                  if (!ruleYaml.trim()) return;
                  setExportLoading(true);
                  setExportResult('');
                  try {
                    const res = await fetch('/api/export', {
                      method: 'POST',
                      headers: { 'Content-Type': 'application/json' },
                      body: JSON.stringify({ rule_yaml: ruleYaml, format: exportFormat })
                    });
                    const data = await res.json();
                    if (data.error) {
                      setExportResult(`Error: ${data.error}`);
                    } else {
                      setExportResult(data.result || '');
                    }
                  } catch {
                    setExportResult('Error: Could not reach export API');
                  } finally {
                    setExportLoading(false);
                  }
                }} disabled={exportLoading || !ruleYaml.trim()}
                  className="px-3 py-1.5 bg-brand hover:bg-brand-hover disabled:opacity-60 text-brand-fg font-semibold rounded-md text-xs flex items-center gap-1.5 cursor-pointer transition-colors">
                  <Download className="w-3 h-3" />
                  <span>{exportLoading ? 'Converting...' : 'Convert'}</span>
                </button>
              </div>
              {exportResult && (
                <div className="relative">
                  <pre className="bg-code-bg border border-code-edge rounded-lg p-3 text-xs font-mono text-code-fg overflow-x-auto max-h-[120px] leading-relaxed whitespace-pre-wrap">
                    {exportResult}
                  </pre>
                  <button onClick={() => {
                    navigator.clipboard.writeText(exportResult);
                    setExportCopied(true);
                    setTimeout(() => setExportCopied(false), 2000);
                  }}
                    className="absolute top-2 right-2 px-2 py-0.5 text-xs font-medium text-fg-secondary hover:text-fg bg-panel-inset rounded border border-edge flex items-center gap-1 cursor-pointer">
                    {exportCopied ? <Check className="w-2.5 h-2.5 text-pass" /> : <Copy className="w-2.5 h-2.5" />}
                    <span>{exportCopied ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
              )}
            </div>
          </div>

          <div className="pt-2.5 border-t border-subtle text-xs text-fg-muted font-mono text-center">
            Engine: SQLite in-memory table
          </div>
        </div>
      </div>
    </div>
  );
};
