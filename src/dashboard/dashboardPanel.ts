import * as vscode from "vscode";
import {
  ThreatFinding,
  ThreatCategory,
  DependencyVulnerability,
  FileProcessingItem,
  WorkspaceFile,
} from "../core/types";
import {
  DynamicIntelEngine,
  ThreatIntelItem,
} from "../engines/dynamicIntelEngine";
import { AIEngine, AIFixAnalysis } from "../engines/aiEngine";
import { createSafeLineReplacement } from "../utils/aiFix";
import {
  CODE_FILE_EXCLUDE_GLOB,
  CODE_FILE_GLOB,
  isIgnoredWorkspacePath,
} from "../core/workspaceFiles";

interface DashboardData {
  totalThreats: number;
  bySeverity: Record<string, number>;
  byCategory: Record<string, number>;
  findings: ThreatFinding[];
  dependencies: DependencyVulnerability[];
  scanTimestamp: string;
  filesScanned: number;
  threatIntel: ThreatIntelItem[];
}

export interface DeepScanProgress {
  status: "running" | "completed" | "failed" | "cancelled";
  scope: "file" | "openFiles" | "workspace" | "selected";
  total: number;
  completed: number;
  currentFile?: string;
  findings: number;
  errors: number;
  message: string;
  files?: FileProcessingItem[];
  error?: string;
}

export class DashboardPanel {
  public static currentPanel: DashboardPanel | undefined;
  public static readonly viewType = "coderedDashboard";
  private static persistedFindings: ThreatFinding[] = [];
  private static persistedFilesScanned = 0;
  private static persistedDependencies: DependencyVulnerability[] = [];
  private readonly panel: vscode.WebviewPanel;
  private disposables: vscode.Disposable[] = [];
  private data: DashboardData;
  private deepScanRunning = false;
  private deepScanCancellation?: vscode.CancellationTokenSource;

  public static createOrShow(extensionUri: vscode.Uri): DashboardPanel {
    const column = vscode.window.activeTextEditor
      ? vscode.window.activeTextEditor.viewColumn
      : undefined;

    if (DashboardPanel.currentPanel) {
      DashboardPanel.currentPanel.panel.reveal(column);
      return DashboardPanel.currentPanel;
    }

    const panel = vscode.window.createWebviewPanel(
      DashboardPanel.viewType,
      "Codered Security Dashboard",
      column || vscode.ViewColumn.One,
      {
        enableScripts: true,
        localResourceRoots: [
          vscode.Uri.joinPath(extensionUri, "dist"),
          vscode.Uri.joinPath(extensionUri, "media"),
        ],
        retainContextWhenHidden: true,
      },
    );

    DashboardPanel.currentPanel = new DashboardPanel(panel, extensionUri);
    return DashboardPanel.currentPanel;
  }

  private constructor(
    panel: vscode.WebviewPanel,
    private extensionUri: vscode.Uri,
  ) {
    this.panel = panel;
    this.data = {
      totalThreats: 0,
      bySeverity: {},
      byCategory: {},
      findings: DashboardPanel.persistedFindings.slice(),
      dependencies: DashboardPanel.persistedDependencies.slice(),
      scanTimestamp: new Date().toISOString(),
      filesScanned: DashboardPanel.persistedFilesScanned,
      threatIntel: [],
    };

    this.update();

    this.panel.onDidDispose(() => this.dispose(), null, this.disposables);

    this.panel.webview.onDidReceiveMessage(
      (message) => {
        switch (message.command) {
          case "openFile":
            this.openFile(message.file, message.line);
            return;
          case "applyFix":
            this.applyFix(
              message.file,
              message.line,
              message.replacement,
              message.originalLine,
              message.findingId,
            );
            return;
          case "refresh":
            vscode.commands.executeCommand("codered.scanWorkspace");
            return;
          case "exportReport":
            this.exportReport();
            return;
          case "askAI":
            this.askAI(message.finding);
            return;
          case "refineAI":
            this.askAI(message.finding, message.instruction);
            return;
          case "runDeepScan":
            this.runDeepScan(message.scope, message.files);
            return;
          case "cancelDeepScan":
            this.deepScanCancellation?.cancel();
            return;
          case "showInfo":
            vscode.window.showInformationMessage(message.text);
            return;
          case "addCustomRule":
            this.addCustomRule(message.rule);
            return;
          case "requestWorkspaceFiles":
            this.sendWorkspaceFiles();
            return;
        }
      },
      null,
      this.disposables,
    );

    this.fetchIntel();
    setTimeout(() => this.sendWorkspaceFiles(), 200);
  }

  private async sendWorkspaceFiles(): Promise<void> {
    const files = await this.getWorkspaceCodeFiles();
    const workspaceFiles: WorkspaceFile[] = files.map((uri) => ({
      path: uri.fsPath,
      relativePath: vscode.workspace.asRelativePath(uri, false),
      name: uri.fsPath.split(/[\\/]/).pop() || uri.fsPath,
      extension: uri.fsPath.includes(".")
        ? `.${uri.fsPath.split(".").pop()!.toLowerCase()}`
        : "",
    }));
    this.panel.webview.postMessage({
      command: "workspaceFiles",
      files: workspaceFiles,
    });
  }

  private async fetchIntel() {
    this.data.threatIntel = await DynamicIntelEngine.getLatestIntel();
    this.updateDataView();
  }

  private async addCustomRule(rule: any) {
    if (!vscode.workspace.workspaceFolders) {
      vscode.window.showErrorMessage(
        "No workspace folder found to save custom rules.",
      );
      return;
    }
    const uri = vscode.Uri.joinPath(
      vscode.workspace.workspaceFolders[0].uri,
      ".codered.json",
    );
    let rules = [];
    try {
      const data = await vscode.workspace.fs.readFile(uri);
      rules = JSON.parse(Buffer.from(data).toString("utf8"));
      if (!Array.isArray(rules)) rules = [];
    } catch (e) {}

    rules.push(rule);

    await vscode.workspace.fs.writeFile(
      uri,
      Buffer.from(JSON.stringify(rules, null, 2), "utf8"),
    );
    vscode.window.showInformationMessage(
      "Custom rule added successfully. Re-scanning workspace...",
    );
    vscode.commands.executeCommand("codered.scanWorkspace");
  }

  private async applyFix(
    file: string,
    line: number,
    replacement: string,
    originalLine?: string,
    findingId?: string,
  ) {
    try {
      const uri = vscode.Uri.file(file);
      const doc = await vscode.workspace.openTextDocument(uri);
      const edit = new vscode.WorkspaceEdit();
      const safeReplacement = createSafeLineReplacement(
        doc,
        line,
        replacement,
        originalLine,
      );
      edit.replace(doc.uri, safeReplacement.range, safeReplacement.text);
      await vscode.workspace.applyEdit(edit);
      await doc.save();

      this.removeFinding(findingId, file);

      vscode.window.showInformationMessage(
        "Codered: Applied security fix automatically.",
      );
      vscode.commands.executeCommand("codered.scanWorkspace");
    } catch (e) {
      vscode.window.showErrorMessage(`Failed to apply fix: ${e}`);
    }
  }

  private async exportReport() {
    const wsF = vscode.workspace.workspaceFolders;
    const uri = await vscode.window.showSaveDialog({
      defaultUri: wsF
        ? vscode.Uri.joinPath(wsF[0].uri, "codered-report.html")
        : undefined,
      filters: { "HTML Reports": ["html"] },
    });

    if (uri) {
      const { findings, bySeverity, totalThreats, scanTimestamp } = this.data;

      const rows = findings
        .map((f) => {
          const s = (f.severity || "info").toLowerCase();
          return `<tr>
          <td><span class="badge ${s}">${f.severity}</span></td>
          <td><strong>${f.rule}</strong><br><small>${f.cweId || "N/A"}</small></td>
          <td>${f.file}:${f.line + 1}</td>
          <td>${f.message}</td>
        </tr>`;
        })
        .join("");

      const htmlContent = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Codered Security Report</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; padding: 40px; color: #333; }
    h1 { color: #0e639c; border-bottom: 2px solid #0e639c; padding-bottom: 10px; }
    .stats { display: flex; gap: 20px; margin: 20px 0; }
    .stat-box { padding: 15px; border: 1px solid #ddd; border-radius: 8px; flex: 1; text-align: center; }
    .stat-box h3 { margin: 0; font-size: 14px; color: #666; text-transform: uppercase; }
    .stat-box .val { font-size: 28px; font-weight: bold; margin-top: 10px; }
    .crit { color: #ff4444; } .high { color: #ff8800; } .med { color: #ffaa00; } .low { color: #44bb44; }
    table { width: 100%; border-collapse: collapse; margin-top: 30px; font-size: 13px; }
    th, td { padding: 12px; border: 1px solid #ddd; text-align: left; }
    th { background-color: #f5f5f5; font-weight: bold; }
    .badge { padding: 4px 8px; border-radius: 12px; color: white; font-weight: bold; font-size: 11px; text-transform: uppercase; }
    .badge.critical { background: #ff4444; } .badge.high { background: #ff8800; }
    .badge.medium { background: #ffaa00; } .badge.low { background: #44bb44; }
    .badge.info { background: #4488ff; }
  </style>
</head>
<body>
  <h1>🛡️ Codered Compliance & Security Report</h1>
  <p><strong>Generated on:</strong> ${scanTimestamp}</p>
  
  <div class="stats">
    <div class="stat-box"><h3>Total Threats xxx</h3><div class="val">${totalThreats}</div></div>
    <div class="stat-box"><h3>Critical</h3><div class="val crit">${bySeverity["critical"] || 0}</div></div>
    <div class="stat-box"><h3>High</h3><div class="val high">${bySeverity["high"] || 0}</div></div>
    <div class="stat-box"><h3>Medium</h3><div class="val med">${bySeverity["medium"] || 0}</div></div>
  </div>

  <h2>Findings Detail</h2>
  <table>
    <thead>
      <tr><th>Severity</th><th>Vulnerability</th><th>File : Line</th><th>Description</th></tr>
    </thead>
    <tbody>
      ${rows}
    </tbody>
  </table>
  
  <footer style="margin-top: 40px; font-size: 11px; text-align: center; color: #888;">
    Generated by Codered VS Code Extension
  </footer>
</body>
</html>`;

      await vscode.workspace.fs.writeFile(
        uri,
        Buffer.from(htmlContent, "utf8"),
      );
      vscode.window.showInformationMessage(
        `Codered report saved to ${uri.fsPath}`,
      );
    }
  }

  private async openFile(file: string, line: number) {
    try {
      const doc = await vscode.workspace.openTextDocument(file);
      const editor = await vscode.window.showTextDocument(doc);
      const range = new vscode.Range(line, 0, line, 0);
      editor.selection = new vscode.Selection(range.start, range.end);
      editor.revealRange(range);
    } catch (e) {
      vscode.window.showErrorMessage(`Could not open file: ${file}`);
    }
  }

  private async askAI(finding: ThreatFinding, refinement?: string) {
    try {
      this.panel.webview.postMessage({
        command: "aiLoading",
        findingId: finding.id,
      });
      if (!finding.file) throw new Error("The finding has no source file.");
      const document = await vscode.workspace.openTextDocument(
        vscode.Uri.file(finding.file),
      );
      const fileContent = document.getText();
      const ruleName = finding.rule || finding.ruleName || "Unknown Rule";
      const message = finding.message;
      const response: AIFixAnalysis = await AIEngine.analyzeVulnerability(
        ruleName,
        message,
        fileContent,
        document.fileName,
        finding.line,
        refinement,
      );

      this.panel.webview.postMessage({
        command: "aiResponse",
        findingId: finding.id,
        response: response,
      });
    } catch (e) {
      const errorMessage = e instanceof Error ? e.message : String(e);
      vscode.window.showErrorMessage(`AI Error: ${errorMessage}`);
      this.panel.webview.postMessage({
        command: "aiError",
        findingId: finding.id,
        error: errorMessage,
      });
    }
  }

  private async getWorkspaceCodeFiles(): Promise<vscode.Uri[]> {
    const files = await vscode.workspace.findFiles(
      CODE_FILE_GLOB,
      CODE_FILE_EXCLUDE_GLOB,
    );
    return files.filter((uri) => !isIgnoredWorkspacePath(uri.fsPath));
  }

  private getOpenEditorUris(): vscode.Uri[] {
    const uris: vscode.Uri[] = vscode.window.visibleTextEditors.map(
      (editor) => editor.document.uri,
    );
    if (vscode.window.activeTextEditor) {
      uris.unshift(vscode.window.activeTextEditor.document.uri);
    }
    for (const group of vscode.window.tabGroups.all) {
      for (const tab of group.tabs) {
        if (tab.input instanceof vscode.TabInputText) {
          uris.push(tab.input.uri);
        }
      }
    }

    const seen = new Set<string>();
    return uris
      .filter((uri) => uri.scheme === "file")
      .filter((uri) => !isIgnoredWorkspacePath(uri.fsPath))
      .filter((uri) => {
        const key = uri.toString();
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      });
  }

  private async runDeepScan(
    scope: "file" | "openFiles" | "workspace" | "selected",
    selectedPaths?: unknown,
  ) {
    if (this.deepScanRunning) {
      this.panel.webview.postMessage({
        command: "deepScanProgress",
        progress: {
          status: "running",
          message: "A deep scan is already running.",
        },
      });
      return;
    }

    this.deepScanRunning = true;
    this.deepScanCancellation = new vscode.CancellationTokenSource();
    try {
      let filesToScan: vscode.Uri[] = [];
      if (scope === "file" && vscode.window.activeTextEditor) {
        filesToScan.push(vscode.window.activeTextEditor.document.uri);
      } else if (scope === "openFiles") {
        filesToScan = this.getOpenEditorUris();
      } else if (scope === "workspace") {
        filesToScan = await this.getWorkspaceCodeFiles();
      } else if (scope === "selected") {
        const allowedFiles = await this.getWorkspaceCodeFiles();
        const allowedByKey = new Map(
          allowedFiles.map((uri) => [this.fileKey(uri.fsPath), uri]),
        );
        if (Array.isArray(selectedPaths)) {
          for (const selectedPath of selectedPaths) {
            if (typeof selectedPath !== "string") continue;
            const uri = allowedByKey.get(this.fileKey(selectedPath));
            if (uri) filesToScan.push(uri);
          }
        }
      }

      if (filesToScan.length === 0) {
        vscode.window.showWarningMessage("No files to scan.");
        this.postDeepScanProgress({
          status: "failed",
          scope,
          total: 0,
          completed: 0,
          findings: 0,
          errors: 0,
          message: "No supported files were found to scan.",
          error: "No files to scan.",
        });
        return;
      }

      const existingFindings = this.data.findings.slice();
      const replacedAIFiles = new Set<string>();
      let newFindings: ThreatFinding[] = [];
      let errors = 0;
      this.updateFindings(existingFindings, 0);
      const processingFiles: FileProcessingItem[] = filesToScan.map((uri) => ({
        path: uri.fsPath,
        relativePath: vscode.workspace.asRelativePath(uri, false),
        name: uri.fsPath.split(/[\\/]/).pop() || uri.fsPath,
        status: "queued",
        findings: 0,
        bySeverity: {},
      }));
      this.postDeepScanProgress({
        status: "running",
        scope,
        total: filesToScan.length,
        completed: 0,
        findings: 0,
        errors: 0,
        message: `Preparing to scan ${filesToScan.length} file(s)...`,
        files: this.copyProcessingFiles(processingFiles),
      });

      await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: "Codered AI Deep Scan in progress...",
          cancellable: true,
        },
        async (progress, token) => {
          const cancellation = this.deepScanCancellation!;
          token.onCancellationRequested(() => cancellation.cancel());

          const configuredConcurrency = vscode.workspace
            .getConfiguration("codered")
            .get<number>("aiScanConcurrency", 3);
          const requestedConcurrency = Number.isFinite(configuredConcurrency)
            ? Math.floor(configuredConcurrency)
            : 3;
          const concurrency = Math.min(
            filesToScan.length,
            Math.max(1, Math.min(8, requestedConcurrency)),
          );
          const results: Array<ThreatFinding[] | undefined> = new Array(
            filesToScan.length,
          );
          const failed: boolean[] = new Array(filesToScan.length).fill(false);
          let nextIndex = 0;
          let completed = 0;

          const scanNext = async (): Promise<void> => {
            while (true) {
              if (
                token.isCancellationRequested ||
                cancellation.token.isCancellationRequested
              )
                return;
              const index = nextIndex++;
              if (index >= filesToScan.length) return;

              const uri = filesToScan[index];
              processingFiles[index].status = "processing";
              this.postDeepScanProgress({
                status: "running",
                scope,
                total: filesToScan.length,
                completed,
                currentFile: processingFiles[index].name,
                findings: newFindings.length,
                errors,
                message: `Processing ${processingFiles[index].name}...`,
                files: this.copyProcessingFiles(processingFiles),
              });
              const fileName = uri.fsPath.split(/[\\/]/).pop() || uri.fsPath;
              try {
                const doc = await vscode.workspace.openTextDocument(uri);
                const rawFindings = await AIEngine.performDeepScan(
                  doc.getText(),
                  doc.fileName,
                );
                results[index] = rawFindings.map((f) => ({
                  id: "ai-" + Math.random().toString(36).substring(7),
                  rule: f.rule || "AI Insight",
                  message: f.message || "AI detected a potential issue",
                  severity: f.severity || "Medium",
                  category: ThreatCategory.Vulnerability,
                  file: doc.uri.fsPath,
                  line: Math.min(
                    typeof f.line === "number" ? f.line : 0,
                    Math.max(0, doc.lineCount - 1),
                  ),
                  startCol: f.startCol || 0,
                  endCol: f.endCol || 100,
                  match: f.match || "",
                  isAI: true,
                }));
                const fileFindings = results[index] || [];
                processingFiles[index].status = "completed";
                processingFiles[index].findings = fileFindings.length;
                processingFiles[index].bySeverity =
                  this.countSeverities(fileFindings);
                replacedAIFiles.add(this.fileKey(doc.uri.fsPath));
              } catch (e) {
                errors++;
                failed[index] = true;
                console.error(`AI Scan error on ${uri.fsPath}:`, e);
                results[index] = [];
                processingFiles[index].status = "failed";
                processingFiles[index].error =
                  e instanceof Error ? e.message : String(e);
              }

              completed++;
              newFindings = results.flatMap((result) => result || []);
              const combinedFindings = this.composeDeepScanFindings(
                existingFindings,
                replacedAIFiles,
                newFindings,
              );
              progress.report({
                message: `Finished ${fileName} (${completed}/${filesToScan.length})`,
                increment: (1 / filesToScan.length) * 100,
              });
              this.updateFindings(combinedFindings, completed);
              this.postDeepScanProgress({
                status: "running",
                scope,
                total: filesToScan.length,
                completed,
                currentFile: fileName,
                findings: newFindings.length,
                errors,
                message: !failed[index]
                  ? `Finished ${fileName} (${completed}/${filesToScan.length})`
                  : `Failed ${fileName} (${completed}/${filesToScan.length})`,
                files: this.copyProcessingFiles(processingFiles),
              });
            }
          };

          await Promise.all(
            Array.from({ length: concurrency }, () => scanNext()),
          );
          newFindings = results.flatMap((result) => result || []);
          const combinedFindings = this.composeDeepScanFindings(
            existingFindings,
            replacedAIFiles,
            newFindings,
          );
          if (
            token.isCancellationRequested ||
            cancellation.token.isCancellationRequested
          ) {
            processingFiles.forEach((file) => {
              if (file.status === "queued" || file.status === "processing")
                file.status = "cancelled";
            });
            this.updateFindings(combinedFindings, completed);
            this.postDeepScanProgress({
              status: "cancelled",
              scope,
              total: filesToScan.length,
              completed,
              findings: newFindings.length,
              errors,
              message: "Deep scan cancelled.",
              files: this.copyProcessingFiles(processingFiles),
            });
            return;
          }

          this.updateFindings(combinedFindings, filesToScan.length);
          const completionMessage =
            errors > 0
              ? `Deep scan finished with ${errors} failed file(s). Found ${newFindings.length} insight(s).`
              : `Deep scan complete. Found ${newFindings.length} insight(s).`;
          this.postDeepScanProgress({
            status: "completed",
            scope,
            total: filesToScan.length,
            completed: filesToScan.length,
            findings: newFindings.length,
            errors,
            message: completionMessage,
            files: this.copyProcessingFiles(processingFiles),
          });
          vscode.window.showInformationMessage(`Codered: ${completionMessage}`);
        },
      );
    } catch (e) {
      const error = e instanceof Error ? e.message : String(e);
      this.postDeepScanProgress({
        status: "failed",
        scope,
        total: 0,
        completed: 0,
        findings: 0,
        errors: 1,
        message: `Deep scan failed: ${error}`,
        error,
        files: [],
      });
      vscode.window.showErrorMessage(`Codered AI Deep Scan failed: ${error}`);
    } finally {
      this.deepScanRunning = false;
      this.deepScanCancellation?.dispose();
      this.deepScanCancellation = undefined;
    }
  }

  private postDeepScanProgress(progress: DeepScanProgress): void {
    this.panel.webview.postMessage({ command: "deepScanProgress", progress });
  }

  private countSeverities(findings: ThreatFinding[]): Record<string, number> {
    return findings.reduce<Record<string, number>>((counts, finding) => {
      const severity = (finding.severity || "Info").toLowerCase();
      counts[severity] = (counts[severity] || 0) + 1;
      return counts;
    }, {});
  }

  private copyProcessingFiles(
    files: FileProcessingItem[],
  ): FileProcessingItem[] {
    return files.map((file) => ({
      ...file,
      bySeverity: { ...file.bySeverity },
    }));
  }

  public static setDependencies(vulns: DependencyVulnerability[]): void {
    DashboardPanel.persistedDependencies = vulns.slice();
    if (DashboardPanel.currentPanel) {
      DashboardPanel.currentPanel.updateDependencies(vulns);
    }
  }

  public updateDependencies(vulns: DependencyVulnerability[]): void {
    this.data.dependencies = vulns;
    this.updateDataView();
  }

  public getFindings(): ThreatFinding[] {
    return this.data.findings.slice();
  }

  public removeFinding(findingId?: string, file?: string): void {
    if (!findingId) return;
    const fileKey = file ? this.fileKey(file) : undefined;
    const remaining = this.data.findings.filter((finding) => {
      if (finding.id !== findingId) return true;
      return fileKey !== undefined && this.fileKey(finding.file) !== fileKey;
    });
    if (remaining.length !== this.data.findings.length) {
      this.updateFindings(remaining, this.data.filesScanned);
    }
  }

  private composeDeepScanFindings(
    existingFindings: ThreatFinding[],
    replacedAIFiles: Set<string>,
    newFindings: ThreatFinding[],
  ): ThreatFinding[] {
    const retainedFindings = existingFindings.filter((finding) => {
      return !finding.isAI || !replacedAIFiles.has(this.fileKey(finding.file));
    });
    return [...retainedFindings, ...newFindings];
  }

  private fileKey(file?: string): string {
    return (file || "").replace(/\\/g, "/").toLowerCase();
  }

  public updateFindings(findings: ThreatFinding[], filesScanned: number): void {
    this.data.findings = findings;
    this.data.filesScanned = filesScanned;
    this.data.totalThreats = findings.length;
    this.data.scanTimestamp = new Date().toLocaleString();

    this.data.bySeverity = {};
    this.data.byCategory = {};

    DashboardPanel.persistedFindings = findings.slice();
    DashboardPanel.persistedFilesScanned = filesScanned;

    for (const finding of findings) {
      const sevKey = finding.severity.toLowerCase();
      const catKey = finding.category;
      this.data.bySeverity[sevKey] = (this.data.bySeverity[sevKey] || 0) + 1;
      this.data.byCategory[catKey] = (this.data.byCategory[catKey] || 0) + 1;
    }

    this.updateDataView();
  }

  private updateDataView() {
    if (this.panel.webview) {
      this.panel.webview.postMessage({
        command: "updateData",
        data: this.data,
      });
    }
  }

  private update() {
    this.panel.webview.html = this.getWebviewContent();

    setTimeout(() => {
      this.panel.webview.postMessage({
        command: "updateData",
        data: this.data,
      });
    }, 200);
  }

  public dispose(): void {
    DashboardPanel.currentPanel = undefined;
    this.panel.dispose();
    while (this.disposables.length) {
      const x = this.disposables.pop();
      if (x) {
        x.dispose();
      }
    }
  }

  private getNonce() {
    let text = "";
    const possible =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    for (let i = 0; i < 32; i++) {
      text += possible.charAt(Math.floor(Math.random() * possible.length));
    }
    return text;
  }

  private getWebviewContent(): string {
    const scriptUri = this.panel.webview.asWebviewUri(
      vscode.Uri.joinPath(this.extensionUri, "dist", "webview.js"),
    );
    const nonce = this.getNonce();

    return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Codered Security Dashboard</title>
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline' ${this.panel.webview.cspSource}; script-src 'nonce-${nonce}';">
</head>
<body>
    <div id="root"></div>
    <script nonce="${nonce}" src="${scriptUri}"></script>
</body>
</html>`;
  }
}
