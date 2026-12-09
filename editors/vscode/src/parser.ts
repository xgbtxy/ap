import * as path from 'node:path';

export type SeverityLevel = 'error' | 'warning' | 'information';
export type FindingCategory = 'security' | 'mcp-guardrail' | 'agent-exploit' | 'guard-regression' | 'cbom';

export interface ScanCliOptions {
  enableCbom?: boolean;
  cbomOutputPath?: string;
  complianceReportPath?: string;
  craPackDir?: string;
  rulepackPath?: string;
  failOn?: string;
}

export interface ApDiagnosticItem {
  file: string;
  line: number;
  ruleId: string;
  severity: SeverityLevel;
  rawSeverity: string;
  category: FindingCategory;
  cwe?: string;
  algorithm?: string;
  status?: string;
  nistQuantumLevel?: number;
  title: string;
  message: string;
  remediation?: string;
}

export interface ApCbomSummary {
  totalAssets: number;
  quantumVulnerable: number;
  brokenCrypto: number;
  pqcReady: number;
  groverSafe: number;
  readinessScorePct?: number;
  readinessGrade?: string;
}

export interface ApStatusSummary {
  totalIssues: number;
  securityIssues: number;
  mcpGuardrails: number;
  agentExploits: number;
  guardRegressions: number;
  pqcActionable: number;
  pqcReady: number;
  groverSafe: number;
  cbom?: ApCbomSummary;
}

export interface ParsedScanResult {
  diagnostics: ApDiagnosticItem[];
  summary: ApStatusSummary;
  parseError?: string;
}

const FAIL_ON_VALUES = new Set(['none', 'low', 'medium', 'high', 'critical']);
const ACTIONABLE_CBOM = new Set(['quantum-vulnerable', 'broken']);
const MCP_RULE_RE = /^AP-MCP-/i;
const AGENT_EXPLOIT_RULE_RE = /^AP-AGENT-(?:EXPLOIT|POISON)-/i;
const LEGACY_FLAG_RE = /(?:unexpected argument|unknown option|unrecognized option)[\s\S]*--(?:pqc|cbom|compliance-report|cra-pack)/i;

export function buildScanArgs(targetPath: string, opts: ScanCliOptions = {}): string[] {
  const failRaw = typeof opts.failOn === 'string' ? opts.failOn.trim().toLowerCase() : 'none';
  const args = ['scan', '--json', '--fail-on', FAIL_ON_VALUES.has(failRaw) ? failRaw : 'none'];
  const cbomOut = opts.cbomOutputPath?.trim();
  const complianceOut = opts.complianceReportPath?.trim();
  const craOut = opts.craPackDir?.trim();
  if (cbomOut) args.push('--cbom', cbomOut);
  else if (!complianceOut && !craOut && (opts.enableCbom ?? true)) args.push('--pqc');
  if (complianceOut) args.push('--compliance-report', complianceOut);
  if (craOut) args.push('--cra-pack', craOut);
  const rulepack = opts.rulepackPath?.trim();
  if (rulepack) args.push('--rulepack', rulepack);
  args.push(targetPath);
  return args;
}

export function mapSeverity(raw: unknown): SeverityLevel {
  const s = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  return s === 'critical' || s === 'high' ? 'error' : s === 'medium' ? 'warning' : 'information';
}

export function resolveTargetPath(rawFile: string, workspaceRoot: string): string {
  const cleaned = rawFile.trim().replace(/^\.[\\/]/, '');
  const rootNorm = path.resolve(workspaceRoot);
  if (!cleaned) return rootNorm;
  if (/^[a-zA-Z]:(?![\\/])/.test(cleaned)) {
    return path.join(rootNorm, path.basename(cleaned.slice(2)) || 'unknown');
  }
  if (/^[a-zA-Z]:[\\/]/.test(cleaned) || cleaned.startsWith('\\\\') || cleaned.startsWith('/')) {
    return path.normalize(cleaned);
  }
  const resolved = path.resolve(rootNorm, ...cleaned.split(/[\\/]+/).filter(Boolean));
  const rel = path.relative(rootNorm, resolved);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    return path.join(rootNorm, path.basename(cleaned));
  }
  return resolved;
}

export function isUnsupportedPqcFlagError(stderr: string): boolean {
  return LEGACY_FLAG_RE.test(stderr);
}

const asStr = (v: unknown, fb = ''): string => (typeof v === 'string' ? v.trim() : fb);
const asNum = (v: unknown, fb = 0): number => (typeof v === 'number' && Number.isFinite(v) ? v : fb);
const asObj = (v: unknown): Record<string, unknown> | undefined =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
const asArr = (v: unknown): Record<string, unknown>[] =>
  Array.isArray(v) ? v.map(asObj).filter((x): x is Record<string, unknown> => x !== undefined) : [];

export function parseScanOutput(stdout: string, workspaceRoot: string): ParsedScanResult {
  const summary: ApStatusSummary = {
    totalIssues: 0, securityIssues: 0, mcpGuardrails: 0, agentExploits: 0, guardRegressions: 0, pqcActionable: 0, pqcReady: 0, groverSafe: 0,
  };
  const trimmed = stdout.trim();
  if (!trimmed) return { diagnostics: [], summary, parseError: 'Empty output from ap scan.' };

  let root: Record<string, unknown> | undefined;
  try {
    root = asObj(JSON.parse(trimmed));
  } catch (err) {
    return { diagnostics: [], summary, parseError: `Invalid JSON from ap scan: ${err instanceof Error ? err.message : String(err)}` };
  }
  if (!root) return { diagnostics: [], summary, parseError: 'Expected JSON object from ap scan.' };

  const diagnostics: ApDiagnosticItem[] = [];
  for (const f of asArr(root.security_findings)) {
    const rawSeverity = asStr(f.severity, 'medium').toLowerCase();
    const title = asStr(f.title, 'Security finding');
    const ruleId = asStr(f.rule_id, 'AP-SEC');
    const mcp = MCP_RULE_RE.test(ruleId);
    const agentExploit = AGENT_EXPLOIT_RULE_RE.test(ruleId);
    const category: FindingCategory = mcp ? 'mcp-guardrail' : agentExploit ? 'agent-exploit' : 'security';
    diagnostics.push({
      file: resolveTargetPath(asStr(f.file), workspaceRoot), line: Math.max(1, Math.trunc(asNum(f.line, 1))),
      ruleId, severity: mapSeverity(rawSeverity), rawSeverity, category,
      cwe: asStr(f.cwe) || undefined, title, message: asStr(f.message) || title, remediation: asStr(f.remediation) || undefined,
    });
    summary.securityIssues += 1;
    if (mcp) summary.mcpGuardrails += 1;
    if (agentExploit) summary.agentExploits += 1;
  }

  for (const gr of asArr(root.guard_regressions)) {
    const guard = asStr(gr.removed_guard, 'security guard');
    const sym = asStr(gr.enclosing_symbol);
    diagnostics.push({
      file: resolveTargetPath(asStr(gr.file), workspaceRoot), line: Math.max(1, Math.trunc(asNum(gr.line, 1))),
      ruleId: 'GUARD-REGRESSION', severity: 'error', rawSeverity: 'high', category: 'guard-regression',
      title: 'Guard Regression', message: sym ? `Removed guard '${guard}' in ${sym}` : `Removed guard '${guard}'`,
      remediation: 'Restore the removed security check or verify authorization coverage.',
    });
    summary.guardRegressions += 1;
  }

  for (const c of asArr(root.cbom_findings)) {
    const status = asStr(c.status).toLowerCase();
    if (status === 'pqc-ready') { summary.pqcReady += 1; continue; }
    if (status === 'grover-safe') { summary.groverSafe += 1; continue; }
    if (!ACTIONABLE_CBOM.has(status)) continue;
    const rawSeverity = asStr(c.severity, status === 'broken' ? 'high' : 'medium').toLowerCase();
    const algorithm = asStr(c.algorithm) || undefined;
    const title = asStr(c.title) || (algorithm ? `${algorithm} (${status})` : `Crypto asset (${status})`);
    diagnostics.push({
      file: resolveTargetPath(asStr(c.file), workspaceRoot), line: Math.max(1, Math.trunc(asNum(c.line, 1))),
      ruleId: asStr(c.rule_id, status === 'broken' ? 'PQC-BROKEN-CRYPTO' : 'PQC-QUANTUM-VULN'),
      severity: mapSeverity(rawSeverity), rawSeverity, category: 'cbom', cwe: asStr(c.cwe) || undefined, algorithm, status,
      nistQuantumLevel: typeof c.nist_quantum_level === 'number' ? c.nist_quantum_level : undefined,
      title, message: asStr(c.message) || title, remediation: asStr(c.remediation) || undefined,
    });
    summary.pqcActionable += 1;
  }

  const rawCbom = asObj(root.cbom_summary);
  if (rawCbom) {
    const cbom: ApCbomSummary = {
      totalAssets: Math.max(0, Math.trunc(asNum(rawCbom.total_assets, 0))),
      quantumVulnerable: Math.max(0, Math.trunc(asNum(rawCbom.quantum_vulnerable, 0))),
      brokenCrypto: Math.max(0, Math.trunc(asNum(rawCbom.broken_crypto, 0))),
      pqcReady: Math.max(0, Math.trunc(asNum(rawCbom.pqc_ready, summary.pqcReady))),
      groverSafe: Math.max(0, Math.trunc(asNum(rawCbom.grover_safe, summary.groverSafe))),
      readinessScorePct: typeof rawCbom.readiness_score_pct === 'number' ? rawCbom.readiness_score_pct : undefined,
      readinessGrade: asStr(rawCbom.readiness_grade) || undefined,
    };
    summary.cbom = cbom;
    summary.pqcReady = Math.max(summary.pqcReady, cbom.pqcReady);
    summary.groverSafe = Math.max(summary.groverSafe, cbom.groverSafe);
  }
  summary.totalIssues = diagnostics.length;
  return { diagnostics, summary };
}

export function formatDiagnosticMessage(item: ApDiagnosticItem): string {
  const prefix = item.cwe ? `[${item.cwe}] ` : '';
  const body = item.message || item.title;
  return item.remediation ? `${prefix}${body} — Fix: ${item.remediation}` : `${prefix}${body}`;
}

export function formatStatusBarText(summary: ApStatusSummary, scanning = false): string {
  if (scanning) return '$(sync~spin) ap: Scanning...';
  const grade = summary.cbom?.readinessGrade;
  if (summary.totalIssues === 0) return grade ? `$(shield) ap: 0 issues · PQC ${grade}` : '$(shield) ap: 0 issues';
  const noun = summary.totalIssues === 1 ? 'issue' : 'issues';
  if (summary.pqcActionable > 0) return `$(warning) ap: ${summary.totalIssues} ${noun} (${summary.pqcActionable} PQC)`;
  return grade ? `$(warning) ap: ${summary.totalIssues} ${noun} · PQC ${grade}` : `$(warning) ap: ${summary.totalIssues} ${noun}`;
}
