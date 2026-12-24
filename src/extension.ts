import * as vscode from 'vscode';
import { SecretDetectionEngine } from './engines/secretDetection';
import { VulnerabilityEngine } from './engines/vulnerabilityDetection';
import { DependencyScanner } from './engines/dependencyScanner';
import { RemediationEngine } from './engines/remediationEngine';
import { DashboardPanel } from './dashboard/dashboardPanel';
import { ScanOrchestrator } from './core/scanOrchestrator';
import { RuleDatabase } from './rules/ruleDatabase';
import { ThreatFinding } from './core/types';
import { AIEngine } from './engines/aiEngine';
import { createSafeLineReplacement } from './utils/aiFix';
import { CODE_FILE_EXCLUDE_GLOB, CODE_FILE_GLOB, isIgnoredWorkspacePath } from './core/workspaceFiles';
import { SidebarActionsProvider } from './sidebar/sidebarView';

let diagnosticCollection: vscode.DiagnosticCollection;

export function activate(context: vscode.ExtensionContext) {
    diagnosticCollection = vscode.languages.createDiagnosticCollection('codered');
    context.subscriptions.push(diagnosticCollection);

    const statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
    statusBarItem.text = "$(shield) Codered";
    statusBarItem.command = 'codered.openDashboard';
    statusBarItem.show();
    context.subscriptions.push(statusBarItem);

    const ruleDatabase = new RuleDatabase();

    const config = vscode.workspace.getConfiguration('codered');
    const secretEngine = new SecretDetectionEngine(config.get<number>('entropyThreshold', 4.5));
    const vulnEngine = new VulnerabilityEngine(ruleDatabase);
    const dependencyScanner = new DependencyScanner();
    const remediationEngine = new RemediationEngine();

    context.subscriptions.push(
        vscode.languages.registerCodeActionsProvider(
            { scheme: 'file' },
            remediationEngine,
            { providedCodeActionKinds: RemediationEngine.providedCodeActionKinds }
        )
    );
    context.subscriptions.push(
        vscode.languages.registerCodeLensProvider(
            { scheme: 'file' },
            remediationEngine
        )
    );

    context.subscriptions.push(
        vscode.window.registerTreeDataProvider('codered.dashboardView', new SidebarActionsProvider())
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('codered.applyAIFix', async (uri: vscode.Uri, finding: ThreatFinding) => {
            await vscode.window.withProgress({
                location: vscode.ProgressLocation.Notification,
                title: "Codered AI Agent fixing code...",
                cancellable: false
            }, async () => {
                try {
                    const ruleName = finding.rule || finding.ruleName || "Unknown";
                    const document = await vscode.workspace.openTextDocument(uri);
                    const analysis = await AIEngine.analyzeVulnerability(
                        ruleName,
                        finding.message,
                        document.getText(),
                        document.fileName,
                        finding.line
                    );
                    
                    const edit = new vscode.WorkspaceEdit();
                    const safeReplacement = createSafeLineReplacement(
                        document,
                        finding.line,
                        analysis.replacement,
                        analysis.originalLine
                    );
                    edit.replace(uri, safeReplacement.range, safeReplacement.text);
                    await vscode.workspace.applyEdit(edit);
                    await document.save();

                    DashboardPanel.currentPanel?.removeFinding(finding.id, uri.fsPath);
                    
                    vscode.window.showInformationMessage("Codered AI Fix Applied!");
                } catch (e) {
                    vscode.window.showErrorMessage(`AI Fix Failed: ${e}`);
                }
            });
        })
    );

    const orchestrator = new ScanOrchestrator(
        secretEngine,
        vulnEngine,
        remediationEngine,
        statusBarItem
    );

    let allProjectFindings: ThreatFinding[] = [];

    const fileKey = (file?: string): string => (file || '').replace(/\\/g, '/').toLowerCase();
    const mergeStaticFindings = (
        existing: ThreatFinding[],
        scannedFiles: string[],
        staticFindings: ThreatFinding[]
    ): ThreatFinding[] => {
        const scannedFileKeys = new Set(scannedFiles.map(fileKey));
        const retained = existing.filter(finding => {
            return finding.isAI || !scannedFileKeys.has(fileKey(finding.file));
        });
        return [...retained, ...staticFindings];
    };

    const triggerScan = async (document: vscode.TextDocument) => {
        if (!vscode.workspace.getConfiguration('codered').get<boolean>('enableRealTimeScan', true)) {
            return;
        }

        const workspaceFolder = vscode.workspace.getWorkspaceFolder(document.uri);
        if (workspaceFolder) {
            await ruleDatabase.loadCustomWorkspaceRules(workspaceFolder.uri.toString());
        }

        const diagnostics = await orchestrator.scanDocument(document);
        diagnosticCollection.set(document.uri, diagnostics);

        if (DashboardPanel.currentPanel) {
            const findings = orchestrator.getLastFindings();
            remediationEngine.updateFindings(document.uri.toString(), findings);
            const currentFindings = DashboardPanel.currentPanel.getFindings();
            allProjectFindings = mergeStaticFindings(currentFindings, [document.uri.fsPath], findings);
            DashboardPanel.currentPanel.updateFindings(allProjectFindings, 1);
        } else {
            const findings = orchestrator.getLastFindings();
            allProjectFindings = mergeStaticFindings(allProjectFindings, [document.uri.fsPath], findings);
        }
    };

    let timeout: NodeJS.Timeout | undefined = undefined;

    context.subscriptions.push(
        vscode.workspace.onDidChangeTextDocument(event => {
            const delay = vscode.workspace.getConfiguration('codered').get<number>('debounceDelay', 500);
            if (timeout) {
                clearTimeout(timeout);
            }
            timeout = setTimeout(() => triggerScan(event.document), delay);
        })
    );

    context.subscriptions.push(
        vscode.workspace.onDidSaveTextDocument(document => {
            triggerScan(document);
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('codered.scanFile', async () => {
            const editor = vscode.window.activeTextEditor;
            if (editor) {
                const diagnostics = await orchestrator.scanDocument(editor.document);
                diagnosticCollection.set(editor.document.uri, diagnostics);
                vscode.window.showInformationMessage(`Codered: Scanned ${editor.document.fileName}. Found ${diagnostics.length} issue(s).`);
            } else {
                vscode.window.showWarningMessage('Codered: No active document to scan.');
            }
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('codered.scanWorkspace', async () => {
            vscode.window.withProgress({
                location: vscode.ProgressLocation.Notification,
                title: "Codered: Scanning workspace files...",
                cancellable: true
            }, async (progress, token) => {
                if (vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders.length > 0) {
                    await ruleDatabase.loadCustomWorkspaceRules(vscode.workspace.workspaceFolders[0].uri.toString());
                }
                
                const files = (await vscode.workspace.findFiles(CODE_FILE_GLOB, CODE_FILE_EXCLUDE_GLOB))
                    .filter(file => !isIgnoredWorkspacePath(file.fsPath));
                let totalIssues = 0;
                const accumulatedFindings: ThreatFinding[] = [];

                for (let i = 0; i < files.length; i++) {
                    if (token.isCancellationRequested) break;
                    const file = files[i];
                    progress.report({ message: `${file.fsPath}`, increment: (1 / files.length) * 100 });
                    try {
                        const doc = await vscode.workspace.openTextDocument(file);
                        const diagnostics = await orchestrator.scanDocument(doc);
                        diagnosticCollection.set(doc.uri, diagnostics);
                        totalIssues += diagnostics.length;
                        accumulatedFindings.push(...orchestrator.getLastFindings());
                    } catch (e) {
                    }
                }

                if (DashboardPanel.currentPanel) {
                    const currentFindings = DashboardPanel.currentPanel.getFindings();
                    allProjectFindings = mergeStaticFindings(
                        currentFindings,
                        files.map(file => file.fsPath),
                        accumulatedFindings
                    );
                    DashboardPanel.currentPanel.updateFindings(allProjectFindings, files.length);
                } else {
                    allProjectFindings = mergeStaticFindings(
                        allProjectFindings,
                        files.map(file => file.fsPath),
                        accumulatedFindings
                    );
                }

                vscode.window.showInformationMessage(`Codered: Workspace scan complete. Scanned ${files.length} file(s), found ${totalIssues} issue(s).`);
            });
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('codered.openDashboard', () => {
            const panel = DashboardPanel.createOrShow(context.extensionUri);
            if (panel.getFindings().length > 0) {
                return;
            }
            if (allProjectFindings.length > 0) {
                panel.updateFindings(allProjectFindings, allProjectFindings.length > 0 ? -1 : 1); 
            } else {
                vscode.commands.executeCommand('codered.scanWorkspace');
            }
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('codered.scanDependencies', async () => {
            if (!vscode.workspace.getConfiguration('codered').get<boolean>('dependencyScanning.enabled', true)) {
                vscode.window.showInformationMessage('Codered: Dependency scanning is disabled in settings.');
                return;
            }
            const results = await dependencyScanner.scanWorkspace();
            DashboardPanel.setDependencies(results);
            vscode.window.showInformationMessage(`Codered: Found ${results.length} vulnerable dependenc${results.length === 1 ? 'y' : 'ies'}. See the dashboard.`);
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('codered.showFixInfo', (info: string) => {
            vscode.window.showInformationMessage(`Codered Security Guidance: ${info}`);
        })
    );

    if (vscode.window.activeTextEditor) {
        triggerScan(vscode.window.activeTextEditor.document);
    }

    if (context.extensionMode === vscode.ExtensionMode.Development) {
        const distUri = vscode.Uri.joinPath(context.extensionUri, 'dist');
        const watcher = vscode.workspace.createFileSystemWatcher(
            new vscode.RelativePattern(distUri, '*.js')
        );
        let reloadTimer: NodeJS.Timeout | undefined;
        const scheduleReload = () => {
            if (reloadTimer) clearTimeout(reloadTimer);
            reloadTimer = setTimeout(() => {
                reloadTimer = undefined;
                vscode.commands.executeCommand('workbench.action.reloadWindow');
            }, 300);
        };
        watcher.onDidChange(scheduleReload);
        watcher.onDidCreate(scheduleReload);
        context.subscriptions.push(watcher);
    }
}

export function deactivate() {
    if (diagnosticCollection) {
        diagnosticCollection.clear();
        diagnosticCollection.dispose();
    }
}
