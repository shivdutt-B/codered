import * as crypto from "crypto";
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
import { AI_PROVIDERS, isAIProviderId } from "../engines/aiProviders";
import {
  CUSTOM_RULES_FILE,
  normalizeCustomRule,
} from "../rules/ruleDatabase";
import { createSafeLineReplacement } from "../utils/aiFix";
import { buildHtmlReport, countBy } from "../utils/report";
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
  // The single store for scan results. It outlives the panel, and editor UI follows it through the event.
  private static findings: ThreatFinding[] = [];
  private static dependencies: DependencyVulnerability[] = [];
  private static readonly scannedFiles = new Set<string>();
  private static scanTimestamp = "";
  private static readonly findingsChanged = new vscode.EventEmitter<void>();
  public static readonly onDidChangeFindings =
    DashboardPanel.findingsChanged.event;
  private readonly panel: vscode.WebviewPanel;
  private disposables: vscode.Disposable[] = [];
  private threatIntel: ThreatIntelItem[] = [];
  private lastEditorUri?: vscode.Uri;
  private disposed = false;
  private deepScanRunning = false;
  private deepScanCancellation?: vscode.CancellationTokenSource;

  public static createOrShow(extensionUri: vscode.Uri): DashboardPanel {
    const editor = vscode.window.activeTextEditor;
    const column = editor?.viewColumn;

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
    DashboardPanel.currentPanel.lastEditorUri = editor?.document.uri;
    return DashboardPanel.currentPanel;
  }

  private constructor(
    panel: vscode.WebviewPanel,
    private extensionUri: vscode.Uri,
  ) {
    this.panel = panel;
    this.panel.webview.html = this.getWebviewContent();

    // Focusing the dashboard clears activeTextEditor, so remember the last one for "Scan Active File".
    vscode.window.onDidChangeActiveTextEditor(
      (editor) => {
        if (editor) this.lastEditorUri = editor.document.uri;
      },
      null,
      this.disposables,
    );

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
          case "addCustomRule":
            this.addCustomRule(message.rule);
            return;
          case "openCustomRules":
            this.openCustomRules();
            return;
          case "setAIProvider":
          case "setAIModel":
          case "setAIKey":
          case "testAI":
            this.changeAISettings(message);
            return;
          case "scanDependencies":
            vscode.commands.executeCommand("codered.scanDependencies");
            return;
          case "requestWorkspaceFiles":
            this.sendWorkspaceFiles();
            return;
          case "ready":
            this.refreshData();
            this.sendWorkspaceFiles();
            this.sendAISettings();
            return;
        }
      },
      null,
      this.disposables,
    );

    this.fetchIntel();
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
    this.post({
      command: "workspaceFiles",
      files: workspaceFiles,
    });
  }

  private async fetchIntel() {
    this.threatIntel = await DynamicIntelEngine.getLatestIntel();
    this.refreshData();
  }

  public async sendAISettings(): Promise<void> {
    this.post({ command: "aiSettings", settings: await AIEngine.getSettings() });
  }

  private async changeAISettings(message: any): Promise<void> {
    const status = (text: string, isError = false) =>
      this.post({ command: "aiStatus", text, isError });
    try {
      const { command, provider } = message;
      if (command === "testAI") {
        const { label } = AI_PROVIDERS[AIEngine.getProvider()];
        status(`Testing ${label}…`);
        await AIEngine.testConnection();
        status(`${label} is working.`);
        return;
      }

      if (!isAIProviderId(provider)) return;
      const { label } = AI_PROVIDERS[provider];
      if (command === "setAIKey") {
        const key = String(message.key ?? "");
        await AIEngine.setApiKey(provider, key);
        status(`${label} key ${key.trim() ? "saved" : "removed"}.`);
      } else if (command === "setAIProvider") {
        await this.updateSetting("aiProvider", provider);
        status("");
      } else {
        const model = String(message.model ?? "").trim() || undefined;
        if (provider === "ollama") {
          await this.updateSetting("ollamaModel", model);
        } else {
          const models = vscode.workspace
            .getConfiguration("codered")
            .get<Record<string, string>>("aiModels", {});
          // Undefined values are dropped when settings.json is written.
          await this.updateSetting("aiModels", { ...models, [provider]: model });
        }
        status(model ? `${label} will use ${model}.` : `${label} will use its default model.`);
      }
      await this.sendAISettings();
    } catch (e) {
      status(e instanceof Error ? e.message : String(e), true);
    }
  }

  /** Writes to the workspace if it already overrides the setting, or the change would have no effect. */
  private async updateSetting(key: string, value: unknown): Promise<void> {
    const config = vscode.workspace.getConfiguration("codered");
    const target =
      config.inspect(key)?.workspaceValue === undefined
        ? vscode.ConfigurationTarget.Global
        : vscode.ConfigurationTarget.Workspace;
    await config.update(key, value, target);
  }

  private customRulesUri(): vscode.Uri | undefined {
    const folder = vscode.workspace.workspaceFolders?.[0];
    if (!folder) {
      vscode.window.showErrorMessage(
        "Open a workspace folder to use custom rules.",
      );
      return undefined;
    }
    return vscode.Uri.joinPath(folder.uri, CUSTOM_RULES_FILE);
  }

  private async addCustomRule(rule: any) {
    const uri = this.customRulesUri();
    if (!uri) return;
    if (!rule?.name?.trim() || !normalizeCustomRule(rule, 0)) {
      vscode.window.showErrorMessage(
        "Custom rule not saved: it needs a name and a valid regular expression.",
      );
      return;
    }

    let rules: unknown = [];
    try {
      const data = await vscode.workspace.fs.readFile(uri);
      rules = JSON.parse(Buffer.from(data).toString("utf8"));
    } catch (e) {
      // Only a missing file may be created. Anything else would overwrite the user's rules.
      if (!(e instanceof vscode.FileSystemError && e.code === "FileNotFound"))
        rules = undefined;
    }
    if (!Array.isArray(rules)) {
      vscode.window.showErrorMessage(
        `Custom rule not saved: ${CUSTOM_RULES_FILE} could not be read as a JSON array. Fix the file first.`,
      );
      return;
    }

    rules.push(rule);
    await vscode.workspace.fs.writeFile(
      uri,
      Buffer.from(JSON.stringify(rules, null, 2), "utf8"),
    );
    this.post({ command: "customRuleSaved" });
    vscode.window.showInformationMessage(
      "Custom rule added. Re-scanning workspace...",
    );
    vscode.commands.executeCommand("codered.scanWorkspace");
  }

  private async openCustomRules() {
    const uri = this.customRulesUri();
    if (!uri) return;
    try {
      await vscode.window.showTextDocument(uri);
    } catch {
      vscode.window.showInformationMessage(
        `There is no ${CUSTOM_RULES_FILE} yet. Add a rule to create it.`,
      );
    }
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
      if (!(await vscode.workspace.applyEdit(edit)))
        throw new Error("VS Code rejected the edit.");
      await doc.save();

      DashboardPanel.removeFinding(findingId);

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
      const htmlContent = buildHtmlReport(
        DashboardPanel.findings,
        new Date().toLocaleString(),
      );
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
      this.post({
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

      this.post({
        command: "aiResponse",
        findingId: finding.id,
        response: response,
      });
    } catch (e) {
      const errorMessage = e instanceof Error ? e.message : String(e);
      vscode.window.showErrorMessage(`AI Error: ${errorMessage}`);
      this.post({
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
      this.post({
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
      if (scope === "file") {
        const uri =
          vscode.window.activeTextEditor?.document.uri ?? this.lastEditorUri;
        if (uri?.scheme === "file") filesToScan.push(uri);
      } else if (scope === "openFiles") {
        filesToScan = this.getOpenEditorUris();
      } else if (scope === "workspace") {
        filesToScan = await this.getWorkspaceCodeFiles();
      } else if (scope === "selected") {
        const allowedFiles = await this.getWorkspaceCodeFiles();
        const allowedByKey = new Map(
          allowedFiles.map((uri) => [fileKey(uri.fsPath), uri]),
        );
        if (Array.isArray(selectedPaths)) {
          for (const selectedPath of selectedPaths) {
            if (typeof selectedPath !== "string") continue;
            const uri = allowedByKey.get(fileKey(selectedPath));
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

      let newFindings = 0;
      let errors = 0;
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
          const abort = new AbortController();
          cancellation.token.onCancellationRequested(() => abort.abort());
          if (cancellation.token.isCancellationRequested) abort.abort();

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
          let nextIndex = 0;
          let completed = 0;

          const scanNext = async (): Promise<void> => {
            while (!abort.signal.aborted && nextIndex < filesToScan.length) {
              const index = nextIndex++;

              const uri = filesToScan[index];
              processingFiles[index].status = "processing";
              this.postDeepScanProgress({
                status: "running",
                scope,
                total: filesToScan.length,
                completed,
                currentFile: processingFiles[index].name,
                findings: newFindings,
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
                  abort.signal,
                );
                const fileFindings = rawFindings.map((f): ThreatFinding => ({
                  ...f,
                  id: `ai-${crypto.randomUUID()}`,
                  category: ThreatCategory.Vulnerability,
                  file: doc.uri.fsPath,
                  line: Math.min(f.line, Math.max(0, doc.lineCount - 1)),
                  endCol: Math.max(f.startCol + 1, f.endCol),
                  isAI: true,
                }));
                processingFiles[index].status = "completed";
                processingFiles[index].findings = fileFindings.length;
                processingFiles[index].bySeverity = countBy(
                  fileFindings,
                  (f) => f.severity.toLowerCase(),
                );
                newFindings += fileFindings.length;
                DashboardPanel.replaceAIFindings(uri.fsPath, fileFindings);
              } catch (e) {
                if (abort.signal.aborted) return; // cancelled, not failed
                errors++;
                console.error(`AI Scan error on ${uri.fsPath}:`, e);
                processingFiles[index].status = "failed";
                processingFiles[index].error =
                  e instanceof Error ? e.message : String(e);
              }

              completed++;
              progress.report({
                message: `Finished ${fileName} (${completed}/${filesToScan.length})`,
                increment: (1 / filesToScan.length) * 100,
              });
              this.postDeepScanProgress({
                status: "running",
                scope,
                total: filesToScan.length,
                completed,
                currentFile: fileName,
                findings: newFindings,
                errors,
                message: processingFiles[index].status === "completed"
                  ? `Finished ${fileName} (${completed}/${filesToScan.length})`
                  : `Failed ${fileName} (${completed}/${filesToScan.length})`,
                files: this.copyProcessingFiles(processingFiles),
              });
            }
          };

          await Promise.all(
            Array.from({ length: concurrency }, () => scanNext()),
          );
          if (abort.signal.aborted) {
            processingFiles.forEach((file) => {
              if (file.status === "queued" || file.status === "processing")
                file.status = "cancelled";
            });
            this.postDeepScanProgress({
              status: "cancelled",
              scope,
              total: filesToScan.length,
              completed,
              findings: newFindings,
              errors,
              message: "Deep scan cancelled.",
              files: this.copyProcessingFiles(processingFiles),
            });
            return;
          }

          const completionMessage =
            errors > 0
              ? `Deep scan finished with ${errors} failed file(s). Found ${newFindings} insight(s).`
              : `Deep scan complete. Found ${newFindings} insight(s).`;
          this.postDeepScanProgress({
            status: "completed",
            scope,
            total: filesToScan.length,
            completed: filesToScan.length,
            findings: newFindings,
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
    this.post({ command: "deepScanProgress", progress });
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
    DashboardPanel.dependencies = vulns;
    DashboardPanel.currentPanel?.refreshData();
  }

  public static getFindings(): ThreatFinding[] {
    return DashboardPanel.findings;
  }

  /** Replaces the static findings of the scanned files. AI findings and other files are kept. */
  public static replaceStaticFindings(
    scannedFiles: string[],
    findings: ThreatFinding[],
  ): void {
    const scanned = new Set(scannedFiles.map(fileKey));
    scanned.forEach((key) => DashboardPanel.scannedFiles.add(key));
    DashboardPanel.setFindings([
      ...DashboardPanel.findings.filter(
        (f) => f.isAI || !scanned.has(fileKey(f.file)),
      ),
      ...findings,
    ]);
  }

  private static replaceAIFindings(
    file: string,
    findings: ThreatFinding[],
  ): void {
    const key = fileKey(file);
    DashboardPanel.scannedFiles.add(key);
    DashboardPanel.setFindings([
      ...DashboardPanel.findings.filter(
        (f) => !f.isAI || fileKey(f.file) !== key,
      ),
      ...findings,
    ]);
  }

  /** Keeps AI findings on their line when text above them changes; only a new deep scan recomputes them. */
  public static shiftAIFindings(
    file: string,
    changes: readonly vscode.TextDocumentContentChangeEvent[],
  ): void {
    const key = fileKey(file);
    const affected = DashboardPanel.findings.filter(
      (f) => f.isAI && fileKey(f.file) === key,
    );
    for (const { range, text } of affected.length > 0 ? changes : []) {
      const delta =
        text.split("\n").length - 1 - (range.end.line - range.start.line);
      for (const finding of affected) {
        if (
          finding.line > range.end.line ||
          (finding.line === range.end.line && range.end.character === 0)
        )
          finding.line += delta;
      }
    }
  }

  public static removeFinding(findingId?: string): void {
    const remaining = DashboardPanel.findings.filter((f) => f.id !== findingId);
    if (remaining.length !== DashboardPanel.findings.length)
      DashboardPanel.setFindings(remaining);
  }

  private static setFindings(findings: ThreatFinding[]): void {
    DashboardPanel.findings = findings;
    DashboardPanel.scanTimestamp = new Date().toLocaleString();
    DashboardPanel.findingsChanged.fire();
    DashboardPanel.currentPanel?.refreshData();
  }

  private refreshData(): void {
    const { findings, dependencies, scanTimestamp, scannedFiles } =
      DashboardPanel;
    const data: DashboardData = {
      totalThreats: findings.length,
      bySeverity: countBy(findings, (f) => f.severity.toLowerCase()),
      byCategory: countBy(findings, (f) => f.category),
      findings,
      dependencies,
      scanTimestamp,
      filesScanned: scannedFiles.size,
      threatIntel: this.threatIntel,
    };
    this.post({ command: "updateData", data });
  }

  private post(message: unknown): void {
    if (!this.disposed) this.panel.webview.postMessage(message);
  }

  public dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.deepScanCancellation?.cancel();
    DashboardPanel.currentPanel = undefined;
    this.panel.dispose();
    while (this.disposables.length) {
      const x = this.disposables.pop();
      if (x) {
        x.dispose();
      }
    }
  }

  private getWebviewContent(): string {
    const scriptUri = this.panel.webview.asWebviewUri(
      vscode.Uri.joinPath(this.extensionUri, "dist", "webview.js"),
    );
    const nonce = crypto.randomBytes(16).toString("hex");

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

function fileKey(file?: string): string {
  return (file || "").replace(/\\/g, "/").toLowerCase();
}
