import { execFile, type ChildProcess } from 'node:child_process';
import * as path from 'node:path';
import * as vscode from 'vscode';
import {
  buildScanArgs,
  formatDiagnosticMessage,
  formatStatusBarText,
  isUnsupportedPqcFlagError,
  parseScanOutput,
  type ApDiagnosticItem,
  type ApStatusSummary,
  type ScanCliOptions,
  type SeverityLevel,
} from './parser';

const HOMEPAGE_URL = 'https://xgbtxy.github.io/ap/';
const INSTALL_URL = 'https://github.com/xgbtxy/ap#install';
const RELEASES_URL = 'https://github.com/xgbtxy/ap/releases';
const EXEC_TIMEOUT_MS = 30_000;
const EXEC_MAX_BUFFER = 16 * 1024 * 1024;
const SAVE_DEBOUNCE_MS = 400;
const EMPTY_SUMMARY: ApStatusSummary = {
  totalIssues: 0, securityIssues: 0, mcpGuardrails: 0, agentExploits: 0, guardRegressions: 0, pqcActionable: 0, pqcReady: 0, groverSafe: 0,
};

interface ExecResult {
  stdout: string;
  stderr: string;
  code: number;
  enoent: boolean;
  killed: boolean;
}

let activeChild: ChildProcess | undefined;
let debounceTimer: ReturnType<typeof setTimeout> | undefined;
let scanGeneration = 0;
let missingBinaryPrompted = false;
let upgradeHinted = false;

function readConfig() {
  const cfg = vscode.workspace.getConfiguration('ap');
  return {
    binaryPath: (cfg.get<string>('binaryPath') ?? 'ap').trim() || 'ap',
    rulepackPath: (cfg.get<string>('rulepackPath') ?? '').trim(),
    scanOnSave: cfg.get<boolean>('scanOnSave') ?? true,
    enableCbom: cfg.get<boolean>('enableCbom') ?? true,
    failOn: (cfg.get<string>('failOn') ?? 'none').trim() || 'none',
  };
}

function toVscodeSeverity(level: SeverityLevel): vscode.DiagnosticSeverity {
  if (level === 'error') return vscode.DiagnosticSeverity.Error;
  if (level === 'warning') return vscode.DiagnosticSeverity.Warning;
  return vscode.DiagnosticSeverity.Information;
}

function getWorkspaceRoot(uri?: vscode.Uri): string | undefined {
  return (uri ? vscode.workspace.getWorkspaceFolder(uri)?.uri.fsPath : undefined)
    ?? vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
}

function runApBinary(binaryPath: string, args: string[], cwd: string): Promise<ExecResult> {
  return new Promise((resolve) => {
    if (activeChild && !activeChild.killed) activeChild.kill();
    const child = execFile(
      binaryPath,
      args,
      { cwd, timeout: EXEC_TIMEOUT_MS, maxBuffer: EXEC_MAX_BUFFER, windowsHide: true },
      (err, stdout, stderr) => {
        if (activeChild === child) activeChild = undefined;
        const e = err as (NodeJS.ErrnoException & { killed?: boolean; code?: number | string }) | null;
        resolve({
          stdout: typeof stdout === 'string' ? stdout : '',
          stderr: typeof stderr === 'string' ? stderr : '',
          code: typeof e?.code === 'number' ? e.code : err ? 1 : 0,
          enoent: e?.code === 'ENOENT',
          killed: Boolean(e?.killed),
        });
      },
    );
    activeChild = child;
  });
}

function buildRange(filePath: string, lineOneBased: number): vscode.Range {
  const lineIdx = Math.max(0, lineOneBased - 1);
  const targetUriStr = vscode.Uri.file(filePath).toString();
  const openDoc = vscode.workspace.textDocuments.find((d) => d.uri.toString() === targetUriStr);
  if (openDoc && openDoc.lineCount > 0) {
    const clampedIdx = Math.min(openDoc.lineCount - 1, lineIdx);
    const line = openDoc.lineAt(clampedIdx);
    const start = line.firstNonWhitespaceCharacterIndex;
    return new vscode.Range(clampedIdx, start, clampedIdx, Math.max(start + 1, line.text.length));
  }
  return new vscode.Range(lineIdx, 0, lineIdx, 200);
}

function toVscodeDiagnostic(item: ApDiagnosticItem): vscode.Diagnostic {
  const diag = new vscode.Diagnostic(
    buildRange(item.file, item.line),
    formatDiagnosticMessage(item),
    toVscodeSeverity(item.severity),
  );
  diag.source = 'ap';
  diag.code = { value: item.ruleId, target: vscode.Uri.parse(HOMEPAGE_URL) };
  return diag;
}

function formatTooltip(summary: ApStatusSummary): string {
  const lines = [
    'ap Security & PQC CBOM Scanner',
    `Security: ${summary.securityIssues} (MCP: ${summary.mcpGuardrails}, Agent-Exploit: ${summary.agentExploits}) · Guard regressions: ${summary.guardRegressions} · PQC actionable: ${summary.pqcActionable}`,
  ];
  if (summary.cbom) {
    const pct = summary.cbom.readinessScorePct !== undefined ? ` (${summary.cbom.readinessScorePct}%)` : '';
    lines.push(`PQC Grade: ${summary.cbom.readinessGrade ?? 'N/A'}${pct} · ${summary.pqcReady} ready · ${summary.groverSafe} Grover-safe`);
  } else if (summary.pqcReady || summary.groverSafe) {
    lines.push(`PQC assets: ${summary.pqcReady} ready · ${summary.groverSafe} Grover-safe`);
  }
  lines.push('Click to scan workspace');
  return lines.join('\n');
}

async function notifyMissingBinary(binaryPath: string): Promise<void> {
  if (missingBinaryPrompted) return;
  missingBinaryPrompted = true;
  const choice = await vscode.window.showWarningMessage(
    `ap binary ('${binaryPath}') was not found on PATH. Install ap to enable zero-token SAST & PQC CBOM scanning.`,
    'Install Guide',
    'Configure Path',
  );
  if (choice === 'Install Guide') await vscode.env.openExternal(vscode.Uri.parse(INSTALL_URL));
  else if (choice === 'Configure Path') await vscode.commands.executeCommand('workbench.action.openSettings', 'ap.binaryPath');
}

async function hintUpgrade(): Promise<void> {
  if (upgradeHinted) return;
  upgradeHinted = true;
  const pick = await vscode.window.showInformationMessage(
    'Your local ap binary predates v2.112.0, so PQC CBOM scanning is disabled. Upgrade to ap v2.112.0+ for CycloneDX 1.6 CBOM.',
    'Download Release',
  );
  if (pick === 'Download Release') await vscode.env.openExternal(vscode.Uri.parse(RELEASES_URL));
}

function createCodeActionProvider(): vscode.CodeActionProvider {
  return {
    provideCodeActions(_document, _range, context): vscode.CodeAction[] {
      if (!context.diagnostics.some((d) => d.source === 'ap')) return [];
      const mk = (title: string, command: string) => {
        const action = new vscode.CodeAction(title, vscode.CodeActionKind.QuickFix);
        action.command = { command, title };
        return action;
      };
      return [
        mk('ap: Export CycloneDX 1.6 CBOM', 'ap.exportCbom'),
        mk('ap: Export Compliance Evidence Report (HTML)', 'ap.exportComplianceReport'),
        mk('ap: Export EU CRA Offline Evidence Pack', 'ap.exportCraPack'),
        mk('ap: Configure Pro Rulepack (xgbtxy.github.io/ap)', 'ap.openProRulepack'),
      ];
    },
  };
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection('ap-security');
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBar.command = 'ap.scanWorkspace';
  statusBar.text = '$(shield) ap: Ready';
  statusBar.tooltip = 'Click to scan workspace with ap (Security + PQC CBOM)';
  statusBar.show();

  async function executeScan(
    targetPath: string,
    workspaceRoot: string,
    singleFileUri?: vscode.Uri,
    cbomOutputPath?: string,
    complianceReportPath?: string,
    craPackDir?: string,
  ): Promise<boolean> {
    const generation = ++scanGeneration;
    const cfg = readConfig();
    statusBar.text = formatStatusBarText(EMPTY_SUMMARY, true);

    const hasExportTarget = Boolean(cbomOutputPath || complianceReportPath || craPackDir);
    const cliOpts: ScanCliOptions = {
      enableCbom: cfg.enableCbom,
      cbomOutputPath,
      complianceReportPath,
      craPackDir,
      rulepackPath: cfg.rulepackPath || undefined,
      failOn: singleFileUri || hasExportTarget ? 'none' : cfg.failOn,
    };

    let res = await runApBinary(cfg.binaryPath, buildScanArgs(targetPath, cliOpts), workspaceRoot);
    if (generation !== scanGeneration) return false;
    if (res.enoent) {
      statusBar.text = '$(warning) ap: Missing CLI';
      await notifyMissingBinary(cfg.binaryPath);
      return false;
    }

    if (!res.stdout.trim() && isUnsupportedPqcFlagError(res.stderr)) {
      if (hasExportTarget) {
        statusBar.text = '$(warning) ap: Upgrade CLI';
        void hintUpgrade();
        return false;
      }
      void hintUpgrade();
      res = await runApBinary(
        cfg.binaryPath,
        buildScanArgs(targetPath, {
          ...cliOpts,
          enableCbom: false,
          cbomOutputPath: undefined,
          complianceReportPath: undefined,
          craPackDir: undefined,
        }),
        workspaceRoot,
      );
      if (generation !== scanGeneration) return false;
    }

    if (res.killed && !res.stdout.trim()) {
      if (generation === scanGeneration) statusBar.text = '$(warning) ap: Timed out';
      return false;
    }

    const baseDir = singleFileUri ? path.dirname(singleFileUri.fsPath) : workspaceRoot;
    const parsed = parseScanOutput(res.stdout, baseDir);
    if (parsed.parseError) {
      statusBar.text = '$(warning) ap: Scan Error';
      void vscode.window.showErrorMessage(`ap scan failed: ${(res.stderr.trim() || parsed.parseError).slice(0, 240)}`);
      return false;
    }

    if (singleFileUri) {
      diagnostics.set(
        singleFileUri,
        parsed.diagnostics.map((item) => toVscodeDiagnostic({ ...item, file: singleFileUri.fsPath })),
      );
    } else {
      diagnostics.clear();
      const byFile = new Map<string, vscode.Diagnostic[]>();
      for (const item of parsed.diagnostics) {
        const list = byFile.get(item.file) ?? [];
        list.push(toVscodeDiagnostic(item));
        byFile.set(item.file, list);
      }
      for (const [filePath, list] of byFile) diagnostics.set(vscode.Uri.file(filePath), list);
    }

    statusBar.text = formatStatusBarText(parsed.summary, false);
    statusBar.tooltip = formatTooltip(parsed.summary);
    return true;
  }

  context.subscriptions.push(
    diagnostics,
    statusBar,
    vscode.commands.registerCommand('ap.scanWorkspace', async () => {
      const root = getWorkspaceRoot(vscode.window.activeTextEditor?.document.uri);
      if (!root) { void vscode.window.showInformationMessage('Open a workspace folder before running ap scan.'); return; }
      await executeScan(root, root);
    }),
    vscode.commands.registerCommand('ap.scanCurrentFile', async () => {
      const doc = vscode.window.activeTextEditor?.document;
      if (!doc || doc.uri.scheme !== 'file') {
        void vscode.window.showInformationMessage('Open a local file before running ap: Scan Current File.');
        return;
      }
      await executeScan(doc.uri.fsPath, getWorkspaceRoot(doc.uri) ?? path.dirname(doc.uri.fsPath), doc.uri);
    }),
    vscode.commands.registerCommand('ap.exportCbom', async () => {
      const root = getWorkspaceRoot(vscode.window.activeTextEditor?.document.uri);
      if (!root) { void vscode.window.showInformationMessage('Open a workspace folder before exporting CycloneDX 1.6 CBOM.'); return; }
      const cbomPath = path.join(root, 'ap-cbom.cdx.json');
      if (await executeScan(root, root, undefined, cbomPath)) {
        try {
          const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(cbomPath));
          await vscode.window.showTextDocument(doc, { preview: false });
        } catch {
          void vscode.window.showErrorMessage('ap did not write the CBOM file; upgrade to ap v2.112.0+.');
        }
      }
    }),
    vscode.commands.registerCommand('ap.exportComplianceReport', async () => {
      const root = getWorkspaceRoot(vscode.window.activeTextEditor?.document.uri);
      if (!root) { void vscode.window.showInformationMessage('Open a workspace folder before exporting a compliance report.'); return; }
      const reportPath = path.join(root, 'ap-compliance-evidence.html');
      if (await executeScan(root, root, undefined, undefined, reportPath)) {
        try {
          const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(reportPath));
          await vscode.window.showTextDocument(doc, { preview: false });
        } catch {
          void vscode.window.showErrorMessage('ap did not write the compliance report; upgrade to ap v2.113.0+.');
        }
      }
    }),
    vscode.commands.registerCommand('ap.exportCraPack', async () => {
      const root = getWorkspaceRoot(vscode.window.activeTextEditor?.document.uri);
      if (!root) { void vscode.window.showInformationMessage('Open a workspace folder before exporting an EU CRA evidence pack.'); return; }
      const packDir = path.join(root, 'ap-cra-pack');
      if (await executeScan(root, root, undefined, undefined, undefined, packDir)) {
        try {
          const manifestPath = path.join(packDir, 'MANIFEST.sha256');
          const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(manifestPath));
          await vscode.window.showTextDocument(doc, { preview: false });
          void vscode.window.showInformationMessage(`EU CRA offline evidence pack written to ${packDir}`);
        } catch {
          void vscode.window.showErrorMessage('ap did not write the EU CRA evidence pack; upgrade to ap v2.114.0+.');
        }
      }
    }),
    vscode.commands.registerCommand('ap.openProRulepack', async () => {
      const choice = await vscode.window.showQuickPick(
        [
          { label: 'Browse Pro Rulepacks (xgbtxy.github.io/ap)', action: 'web' },
          { label: 'Pick Local JSON Rulepack...', action: 'file' },
          { label: 'Open ap.rulepackPath Setting', action: 'settings' },
          { label: 'Clear Rulepack', action: 'clear' },
        ],
        { placeHolder: 'Configure offline JSON rulepack or Pro Rulepack for ap' },
      );
      if (choice?.action === 'web') await vscode.env.openExternal(vscode.Uri.parse(HOMEPAGE_URL));
      else if (choice?.action === 'settings') await vscode.commands.executeCommand('workbench.action.openSettings', 'ap.rulepackPath');
      else if (choice?.action === 'clear' || choice?.action === 'file') {
        let value = '';
        if (choice.action === 'file') {
          const picked = await vscode.window.showOpenDialog({
            canSelectMany: false,
            filters: { 'JSON rulepack': ['json'] },
            openLabel: 'Use Rulepack',
          });
          if (!picked?.[0]) return;
          value = picked[0].fsPath;
        }
        const target = vscode.workspace.workspaceFolders ? vscode.ConfigurationTarget.Workspace : vscode.ConfigurationTarget.Global;
        await vscode.workspace.getConfiguration('ap').update('rulepackPath', value, target);
        void vscode.window.showInformationMessage(value ? `ap rulepack set: ${value}` : 'ap rulepack cleared.');
      }
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (doc.uri.scheme !== 'file' || !readConfig().scanOnSave) return;
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        debounceTimer = undefined;
        void executeScan(doc.uri.fsPath, getWorkspaceRoot(doc.uri) ?? path.dirname(doc.uri.fsPath), doc.uri);
      }, SAVE_DEBOUNCE_MS);
    }),
    vscode.languages.registerCodeActionsProvider('*', createCodeActionProvider(), {
      providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
    }),
  );
}

export function deactivate(): void {
  scanGeneration++;
  if (debounceTimer) { clearTimeout(debounceTimer); debounceTimer = undefined; }
  if (activeChild && !activeChild.killed) { activeChild.kill(); activeChild = undefined; }
}
