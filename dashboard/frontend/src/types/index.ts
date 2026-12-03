export interface OverviewMetrics {
  total_techniques: number;
  covered: number;
  coverage_pct: number;
  total_rules_tested: number;
  recent_run?: string;
  recent_run_score?: string;
}

export interface TacticCoverage {
  tactic_name: string;
  total_techniques: number;
  covered_techniques: number;
  coverage_pct: number;
}

export interface BestRule {
  source: 'model' | 'sigmahq_reference';
  rule_text: string;
  verdict: string;
  model: string;
  prompt: string;
  set: number;
  run_folder: string;
  repeat: number;
}

export interface TechniqueItem {
  id: string;
  title: string;
  tactics: string[];
  sets: number[];
  best_verdict: string;
  ref_status?: string;
  partial_pass?: boolean;
  events?: Record<string, { shown?: string; variant?: string; benign?: string; shown_image?: string }>;
  best_rule?: BestRule | null;
}

export interface RunItem {
  folder: string;
  date: string;
  set: number | string;
  prompt: string;
  models: string[];
  strict_pass: number;
  single_pass: number;
  syntax_errors: number;
  too_narrow?: number;
  total: number;
  label: 'primary' | 'baseline' | 'exploratory' | 'development';
  temperature?: number;
  repeats?: number;
  results?: Array<{
    model: string;
    technique: string;
    repeat: number;
    strict_pass: string;
    single_pass: string;
    verdict: string;
    tokens_per_second?: number;
    seconds?: number;
  }>;
}

/** verdict is one of PASS, TOO_NARROW, NOISY, MISSED_SHOWN, SYNTAX_ERROR, or ERROR / NOT_RUN in the UI. */
export interface GateTestResult {
  verdict: string;
  reason?: string;
  error?: string | null;
  syntax_ok: boolean;
  fires_shown: boolean;
  fires_variant: boolean;
  fires_benign: boolean;
  events?: { shown: string; variant: string; benign: string; shown_image: string };
}

export interface IocHash {
  value: string;
  type: 'md5' | 'sha1' | 'sha256';
}

export interface IocResult {
  ipv4: string[];
  domains: string[];
  urls: string[];
  hashes: IocHash[];
}

export interface PipelineExecutionResult {
  status?: 'ok' | 'no_technique';
  rule_source?: 'llm' | 'saved_model' | 'sigmahq_reference' | 'none';
  set?: number | null;
  technique_id: string;
  technique_name: string;
  process_image: string;
  extracted_command: string;
  rule_yaml: string;
  verdict: string;
  verdict_explanation: string;
  extract_time: number;
  gen_time: number;
  model: string;
  iocs?: IocResult;
}
