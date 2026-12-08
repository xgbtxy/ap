import test from 'node:test';
import assert from 'node:assert/strict';
import * as path from 'node:path';
import {
  buildScanArgs,
  formatDiagnosticMessage,
  formatStatusBarText,
  isUnsupportedPqcFlagError,
  mapSeverity,
  parseScanOutput,
  resolveTargetPath,
} from '../src/parser.ts';

test('buildScanArgs builds safe execFile argv with --pqc, --cbom, --rulepack, and shell metachars', () => {
  const defaultArgs = buildScanArgs('/repo/app');
  assert.deepEqual(defaultArgs, ['scan', '--json', '--fail-on', 'none', '--pqc', '/repo/app']);

  const withCbomAndPack = buildScanArgs('/repo/my app; rm -rf /', {
    enableCbom: true,
    cbomOutputPath: '/repo/ap-cbom.cdx.json',
    rulepackPath: '/packs/pro-rules.json',
    failOn: 'high',
  });
  assert.deepEqual(withCbomAndPack, [
    'scan',
    '--json',
    '--fail-on',
    'high',
    '--cbom',
    '/repo/ap-cbom.cdx.json',
    '--rulepack',
    '/packs/pro-rules.json',
    '/repo/my app; rm -rf /',
  ]);
  assert.equal(withCbomAndPack.includes('--pqc'), false);

  const legacyArgs = buildScanArgs('/repo', { enableCbom: false, failOn: 'invalid;value' });
  assert.deepEqual(legacyArgs, ['scan', '--json', '--fail-on', 'none', '/repo']);
});

test('parseScanOutput normalizes CWE security findings, guard regressions, and actionable PQC CBOM findings', () => {
  const workspace = path.resolve('/tmp/sample-repo');
  const payload = JSON.stringify({
    security_findings: [
      {
        rule_id: 'CWE-78-SHELL',
        file: 'src/exec.ts',
        line: 42,
        severity: 'critical',
        cwe: 'CWE-78',
        title: 'OS command injection',
        message: 'Unsanitized shell execution detected',
        remediation: 'Use execFile with argument array',
        snippet: 'exec(cmd)',
      },
      {
        rule_id: 'CWE-312-LOG',
        file: './src/log.ts',
        line: 0,
        severity: 'low',
        cwe: 'CWE-312',
        title: 'Sensitive log output',
        message: 'Token logged to stdout',
        remediation: 'Redact secrets before logging',
      },
    ],
    guard_regressions: [
      {
        file: 'src/auth.rs',
        line: 88,
        old_line: 84,
        enclosing_symbol: 'verify_admin',
        removed_guard: 'require_mfa()',
        snippet: '- require_mfa()?;',
      },
    ],
    cbom_findings: [
      {
        rule_id: 'PQC-QUANTUM-VULN',
        algorithm: 'RSA-2048',
        status: 'quantum-vulnerable',
        nist_quantum_level: 0,
        severity: 'medium',
        cwe: 'CWE-327',
        file: 'src/tls.go',
        line: 19,
        title: 'Quantum-vulnerable RSA-2048',
        message: 'RSA-2048 is vulnerable to Shor algorithm',
        remediation: 'Migrate to ML-KEM-768 / hybrid X25519MLKEM768',
      },
      {
        rule_id: 'PQC-BROKEN-CRYPTO',
        algorithm: 'MD5',
        status: 'broken',
        nist_quantum_level: 0,
        severity: 'high',
        cwe: 'CWE-328',
        file: 'src/hash.py',
        line: 7,
        title: 'Broken MD5 hash',
        message: 'MD5 is cryptographically broken',
        remediation: 'Replace with SHA-256 or BLAKE3',
      },
      {
        rule_id: 'PQC-READY',
        algorithm: 'ML-KEM-768',
        status: 'pqc-ready',
        nist_quantum_level: 3,
        severity: 'info',
        file: 'src/kem.rs',
        line: 12,
      },
      {
        rule_id: 'PQC-GROVER-SAFE',
        algorithm: 'SHA-256',
        status: 'grover-safe',
        nist_quantum_level: 1,
        severity: 'info',
        file: 'src/digest.rs',
        line: 25,
      },
    ],
    cbom_summary: {
      total_assets: 4,
      quantum_vulnerable: 1,
      broken_crypto: 1,
      pqc_ready: 1,
      grover_safe: 1,
      readiness_score_pct: 50,
      readiness_grade: 'C',
    },
  });

  const result = parseScanOutput(payload, workspace);
  assert.equal(result.parseError, undefined);
  assert.equal(result.diagnostics.length, 5);
  assert.equal(result.summary.totalIssues, 5);
  assert.equal(result.summary.securityIssues, 2);
  assert.equal(result.summary.guardRegressions, 1);
  assert.equal(result.summary.pqcActionable, 2);
  assert.equal(result.summary.pqcReady, 1);
  assert.equal(result.summary.groverSafe, 1);
  assert.equal(result.summary.cbom?.readinessGrade, 'C');

  const [secCrit, secLow, guardReg, pqcVuln, pqcBroken] = result.diagnostics;
  assert.equal(secCrit.severity, 'error');
  assert.equal(secCrit.line, 42);
  assert.equal(secCrit.file, path.resolve(workspace, 'src', 'exec.ts'));
  assert.match(formatDiagnosticMessage(secCrit), /\[CWE-78\].*Fix: Use execFile/);

  assert.equal(secLow.severity, 'information');
  assert.equal(secLow.line, 1);

  assert.equal(guardReg.ruleId, 'GUARD-REGRESSION');
  assert.equal(guardReg.severity, 'error');
  assert.match(guardReg.message, /require_mfa\(\).*verify_admin/);

  assert.equal(pqcVuln.category, 'cbom');
  assert.equal(pqcVuln.severity, 'warning');
  assert.equal(pqcVuln.algorithm, 'RSA-2048');

  assert.equal(pqcBroken.category, 'cbom');
  assert.equal(pqcBroken.severity, 'error');
  assert.equal(pqcBroken.algorithm, 'MD5');

  assert.equal(formatStatusBarText(result.summary), '$(warning) ap: 5 issues (2 PQC)');
});

test('ignores grover-safe and pqc-ready assets from diagnostics while showing clean PQC grade', () => {
  const payload = JSON.stringify({
    security_findings: [],
    guard_regressions: [],
    cbom_findings: [
      { rule_id: 'PQC-READY', algorithm: 'ML-DSA-65', status: 'pqc-ready', file: 'src/sig.rs', line: 5 },
      { rule_id: 'PQC-GROVER-SAFE', algorithm: 'AES-256-GCM', status: 'grover-safe', file: 'src/enc.rs', line: 9 },
    ],
    cbom_summary: {
      total_assets: 2,
      quantum_vulnerable: 0,
      broken_crypto: 0,
      pqc_ready: 1,
      grover_safe: 1,
      readiness_score_pct: 100,
      readiness_grade: 'A',
    },
  });

  const res = parseScanOutput(payload, '/workspace');
  assert.equal(res.diagnostics.length, 0);
  assert.equal(res.summary.totalIssues, 0);
  assert.equal(res.summary.pqcReady, 1);
  assert.equal(res.summary.groverSafe, 1);
  assert.equal(formatStatusBarText(res.summary), '$(shield) ap: 0 issues · PQC A');
  assert.equal(formatStatusBarText(res.summary, true), '$(sync~spin) ap: Scanning...');
});

test('resolveTargetPath handles POSIX and Windows relative/absolute paths cleanly', () => {
  const root = path.resolve('/workspace/demo');
  assert.equal(resolveTargetPath('crates\\ap-atlas\\src\\cbom.rs', root), path.resolve(root, 'crates', 'ap-atlas', 'src', 'cbom.rs'));
  assert.equal(resolveTargetPath('./src/index.ts', root), path.resolve(root, 'src', 'index.ts'));
  assert.equal(resolveTargetPath('/abs/path/file.ts', root), path.normalize('/abs/path/file.ts'));
  assert.equal(resolveTargetPath('C:\\repo\\src\\main.rs', root), path.normalize('C:\\repo\\src\\main.rs'));
});

test('detects legacy ap CLI without --pqc/--cbom flags and handles malformed JSON without throwing', () => {
  assert.equal(isUnsupportedPqcFlagError("error: unexpected argument '--pqc' found"), true);
  assert.equal(isUnsupportedPqcFlagError("error: unexpected argument '--cbom' found"), true);
  assert.equal(isUnsupportedPqcFlagError('error: file not found'), false);

  assert.equal(mapSeverity('CRITICAL'), 'error');
  assert.equal(mapSeverity('high'), 'error');
  assert.equal(mapSeverity('medium'), 'warning');
  assert.equal(mapSeverity('info'), 'information');

  const empty = parseScanOutput('', '/workspace');
  assert.ok(empty.parseError);
  assert.equal(empty.diagnostics.length, 0);

  const malformed = parseScanOutput('{not-json', '/workspace');
  assert.match(malformed.parseError ?? '', /Invalid JSON/);
  assert.equal(malformed.diagnostics.length, 0);

  const nonObject = parseScanOutput('[]', '/workspace');
  assert.match(nonObject.parseError ?? '', /Expected JSON object/);
});

test('MCP guardrail rules AP-MCP-001..005 are tagged and counted separately from CWE findings', () => {
  const mcp = [1, 2, 3, 4, 5].map((n) => ({
    rule_id: `AP-MCP-00${n}`,
    file: `server/tool${n}.ts`,
    line: 10 + n,
    severity: n <= 2 ? 'critical' : 'high',
    cwe: 'CWE-94',
    title: `MCP guardrail ${n}`,
    message: `MCP tool ${n} lacks a guardrail`,
    remediation: 'Add input validation and an allow-list',
  }));
  const cwe = { rule_id: 'CWE-89-SQL', file: 'db.ts', line: 3, severity: 'high', cwe: 'CWE-89', title: 'SQL injection' };
  const res = parseScanOutput(JSON.stringify({ security_findings: [...mcp, cwe] }), '/ws');
  assert.equal(res.parseError, undefined);
  assert.equal(res.diagnostics.length, 6);
  assert.equal(res.summary.securityIssues, 6);
  assert.equal(res.summary.mcpGuardrails, 5);
  assert.deepEqual(res.diagnostics.slice(0, 5).map((d) => d.ruleId), ['AP-MCP-001', 'AP-MCP-002', 'AP-MCP-003', 'AP-MCP-004', 'AP-MCP-005']);
  assert.ok(res.diagnostics.slice(0, 5).every((d) => d.category === 'mcp-guardrail' && d.severity === 'error'));
  assert.equal(res.diagnostics[5].category, 'security');
  assert.equal(res.summary.cbom, undefined);
});

test('parseScanOutput tolerates real-world ap 2.111 output (no cbom keys, extra fields) and junk entries', () => {
  const res = parseScanOutput(
    JSON.stringify({ root: '.', items: [{ id: 'x' }], guard_regressions: [], security_findings: [null, 7, 'x', { file: 'a.py', line: -5, severity: 'weird' }] }),
    '/ws',
  );
  assert.equal(res.parseError, undefined);
  assert.equal(res.diagnostics.length, 1);
  assert.equal(res.diagnostics[0].line, 1);
  assert.equal(res.diagnostics[0].ruleId, 'AP-SEC');
  assert.equal(res.diagnostics[0].severity, 'information');
  assert.equal(formatStatusBarText(res.summary), '$(warning) ap: 1 issue');
  // JSON stdout with leading/trailing whitespace (exit code 1 runs) still parses
  assert.equal(parseScanOutput('\n  {"security_findings": []}\n', '/ws').parseError, undefined);
});

test('cbom_summary grades flow into the status bar and counts fall back to cbom_findings', () => {
  for (const grade of ['A', 'B', 'C', 'D', 'F']) {
    const res = parseScanOutput(JSON.stringify({ cbom_summary: { total_assets: 3, readiness_grade: grade, readiness_score_pct: 42 } }), '/ws');
    assert.equal(res.summary.cbom?.readinessGrade, grade);
    assert.equal(res.summary.cbom?.readinessScorePct, 42);
    assert.equal(formatStatusBarText(res.summary), `$(shield) ap: 0 issues \u00b7 PQC ${grade}`);
  }
  const res = parseScanOutput(JSON.stringify({
    cbom_findings: [
      { status: 'pqc-ready', file: 'a.rs', line: 1 },
      { status: 'pqc-ready', file: 'b.rs', line: 1 },
      { status: 'grover-safe', file: 'c.rs', line: 1 },
      { status: 'quantum-vulnerable', algorithm: 'ECDSA-P256', file: 'd.rs', line: 4 },
      { status: 'unknown-status', file: 'e.rs', line: 1 },
    ],
    cbom_summary: { total_assets: 5 },
  }), '/ws');
  assert.equal(res.summary.pqcReady, 2);
  assert.equal(res.summary.groverSafe, 1);
  assert.equal(res.summary.cbom?.pqcReady, 2);
  assert.equal(res.diagnostics.length, 1);
  assert.equal(res.diagnostics[0].ruleId, 'PQC-QUANTUM-VULN');
  assert.equal(res.diagnostics[0].title, 'ECDSA-P256 (quantum-vulnerable)');
  assert.equal(res.diagnostics[0].severity, 'warning');
  assert.equal(formatStatusBarText(res.summary), '$(warning) ap: 1 issue (1 PQC)');
});

test('broken CBOM findings default to high severity / PQC-BROKEN-CRYPTO when fields are omitted', () => {
  const res = parseScanOutput(JSON.stringify({ cbom_findings: [{ status: 'broken', algorithm: 'SHA-1', file: 'x.go', line: 2 }] }), '/ws');
  assert.equal(res.diagnostics[0].ruleId, 'PQC-BROKEN-CRYPTO');
  assert.equal(res.diagnostics[0].severity, 'error');
  assert.equal(res.diagnostics[0].rawSeverity, 'high');
});

test('legacy flag detection matches clap output for --pqc/--cbom only', () => {
  const clap = "error: unexpected argument '--pqc' found\n\n  tip: to pass '--pqc' as a value, use '-- --pqc'\n";
  assert.equal(isUnsupportedPqcFlagError(clap), true);
  assert.equal(isUnsupportedPqcFlagError("error: unrecognized option '--cbom'"), true);
  assert.equal(isUnsupportedPqcFlagError("error: unexpected argument '--rulepack' found"), false);
  assert.equal(isUnsupportedPqcFlagError(''), false);
});

test('buildScanArgs edge cases: whitespace trimming, case-insensitive fail-on, blank paths, cbom precedence', () => {
  assert.deepEqual(buildScanArgs('/r', { failOn: ' HIGH ' }), ['scan', '--json', '--fail-on', 'high', '--pqc', '/r']);
  assert.deepEqual(buildScanArgs('/r', { cbomOutputPath: '   ', rulepackPath: '  ', enableCbom: false }), ['scan', '--json', '--fail-on', 'none', '/r']);
  assert.deepEqual(buildScanArgs('/r', { cbomOutputPath: '/o.json', enableCbom: false }), ['scan', '--json', '--fail-on', 'none', '--cbom', '/o.json', '/r']);
  assert.deepEqual(buildScanArgs('--weird path', {}).slice(-1), ['--weird path']);
  // @ts-expect-error non-string failOn must not throw
  assert.equal(buildScanArgs('/r', { failOn: 5 })[3], 'none');
});

test('resolveTargetPath handles UNC, empty, and dot-prefixed Windows paths', () => {
  const root = path.resolve('/workspace/demo');
  assert.equal(resolveTargetPath('', root), path.normalize(root));
  assert.equal(resolveTargetPath('.\\src\\a.ts', root), path.resolve(root, 'src', 'a.ts'));
  assert.equal(resolveTargetPath('\\\\srv\\share\\a.ts', root), path.normalize('\\\\srv\\share\\a.ts'));
});

test('supports --compliance-report, --cra-pack, and AP-AGENT-EXPLOIT-001..004 diagnostics', () => {
  assert.deepEqual(
    buildScanArgs('/repo', { complianceReportPath: '/repo/compliance.html', craPackDir: '/repo/cra-pack' }),
    ['scan', '--json', '--fail-on', 'none', '--compliance-report', '/repo/compliance.html', '--cra-pack', '/repo/cra-pack', '/repo'],
  );
  assert.equal(isUnsupportedPqcFlagError("error: unexpected argument '--cra-pack' found"), true);
  assert.equal(isUnsupportedPqcFlagError("error: unexpected argument '--compliance-report' found"), true);

  const payload = JSON.stringify({
    security_findings: [
      {
        rule_id: 'AP-AGENT-EXPLOIT-001',
        file: 'scripts/run.sh',
        line: 3,
        severity: 'high',
        cwe: 'CWE-693/CWE-284',
        title: 'Guardrail bypass',
        message: 'Explicit bypass flag',
      },
      {
        rule_id: 'AP-AGENT-EXPLOIT-002',
        file: 'scripts/eval.sh',
        line: 8,
        severity: 'critical',
        cwe: 'CWE-94/CWE-427',
        title: 'Host tampering',
        message: 'LD_PRELOAD injection',
      },
    ],
  });
  const res = parseScanOutput(payload, '/ws');
  assert.equal(res.parseError, undefined);
  assert.equal(res.summary.securityIssues, 2);
  assert.equal(res.summary.agentExploits, 2);
  assert.equal(res.summary.mcpGuardrails, 0);
  assert.ok(res.diagnostics.every((d) => d.category === 'agent-exploit' && d.severity === 'error'));
});
