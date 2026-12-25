import * as vscode from 'vscode';
import { SecretDetectionEngine } from './engines/secretDetection';
import { VulnerabilityEngine } from './engines/vulnerabilityDetection';
import { DependencyScanner } from './engines/dependencyScanner';
import { RemediationEngine, applyAIFix } from './engines/remediationEngine';
import { DashboardPanel } from './dashboard/dashboardPanel';
import { ScanOrchestrator, toDiagnostic } from './core/scanOrchestrator';
import { RuleDatabase } from './rules/ruleDatabase';
import { ThreatFinding } from './core/types';
import { AIEngine } from './engines/aiEngine';
import { AI_PROVIDERS } from './engines/aiProviders';
import { CODE_FILE_EXCLUDE_GLOB, CODE_FILE_GLOB, isIgnoredWorkspacePath } from './core/workspaceFiles';
import { SidebarActionsProvider } from './sidebar/sidebarView';

let diagnosticCollection: vscode.DiagnosticCollection;

/** Moves an API key left in plain-text settings by older versions into secret storage. */
async function migrateApiKey(): Promise<void> {
    const config = vscode.workspace.getConfiguration('codered');
    const inspected = config.inspect<string>('apiKey');
    const apiKey = inspected?.workspaceValue || inspected?.globalValue;
    if (!apiKey) return;

    await AIEngine.setApiKey('deepseek', apiKey);
    if (inspected?.globalValue !== undefined) await config.update('apiKey', undefined, vscode.ConfigurationTarget.Global);
    if (inspected?.workspaceValue !== undefined) await config.update('apiKey', undefined, vscode.ConfigurationTarget.Workspace);
    vscode.window.showInformationMessage('Codered: Moved your AI API key from settings into secure storage.');
}

export function activate(context: vscode.ExtensionContext) {
    diagnosticCollection = vscode.languages.createDiagnosticCollection('codered');
    context.subscriptions.push(diagnosticCollection);

    const statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
    statusBarItem.text = '$(shield) Codered';
    statusBarItem.command = 'codered.openDashboard';
    statusBarItem.show();
    context.subscriptions.push(statusBarItem);

    AIEngine.useSecretStorage(context.secrets);
    migrateApiKey().catch(e => vscode.window.showErrorMessage(`Codered: Could not move the API key to secure storage: ${e}`));

    const ruleDatabase = new RuleDatabase();
    const orchestrator = new ScanOrchestrator(new SecretDetectionEngine(), new VulnerabilityEngine(ruleDatabase));
    const dependencyScanner = new DependencyScanner();
    const remediationEngine = new RemediationEngine();

    context.subscriptions.push(
        vscode.languages.registerCodeActionsProvider(
            { scheme: 'file' },
            remediationEngine,
            { providedCodeActionKinds: RemediationEngine.providedCodeActionKinds }
        ),
        vscode.languages.registerCodeLensProvider({ scheme: 'file' }, remediationEngine),
        vscode.window.registerTreeDataProvider('codered.dashboardView', new SidebarActionsProvider())
    );

    // Keeps the dashboard's AI settings right when they are changed elsewhere.
    context.subscriptions.push(
        context.secrets.onDidChange(() => DashboardPanel.currentPanel?.sendAISettings()),
        vscode.workspace.onDidChangeConfiguration(event => {
            if (event.affectsConfiguration('codered')) DashboardPanel.currentPanel?.sendAISettings();
        })
    );

    // Squiggles, code lenses and the status bar all follow the shared findings, AI ones included.
    context.subscriptions.push(DashboardPanel.onDidChangeFindings(() => {
        const findings = DashboardPanel.getFindings();
        const byFile = new Map<string, ThreatFinding[]>();
        for (const finding of findings) {
            const key = vscode.Uri.file(finding.file || '').toString();
            const fileFindings = byFile.get(key);
            if (fileFindings) fileFindings.push(finding);
            else byFile.set(key, [finding]);
        }

        diagnosticCollection.clear();
        diagnosticCollection.set([...byFile].map(([uri, list]) => [vscode.Uri.parse(uri), list.map(toDiagnostic)]));
        remediationEngine.setFindings(byFile);
        statusBarItem.text = findings.length > 0 ? `$(shield) ${findings.length} Threat(s)` : '$(check) Codered: Clean';
        statusBarItem.backgroundColor = findings.length > 0
            ? new vscode.ThemeColor('statusBarItem.errorBackground')
            : undefined;
    }));

    const scanDocument = async (document: vscode.TextDocument): Promise<ThreatFinding[]> => {
        const folder = vscode.workspace.getWorkspaceFolder(document.uri);
        if (folder) await ruleDatabase.loadCustomWorkspaceRules(folder.uri);
        const findings = orchestrator.scanDocument(document);
        DashboardPanel.replaceStaticFindings([document.uri.fsPath], findings);
        return findings;
    };

    const realTimeScanEnabled = () => vscode.workspace.getConfiguration('codered').get<boolean>('enableRealTimeScan', true);
    const pendingScans = new Map<string, NodeJS.Timeout>();

    context.subscriptions.push(
        vscode.workspace.onDidChangeTextDocument(({ document, contentChanges }) => {
            if (document.uri.scheme !== 'file' || contentChanges.length === 0) return;
            DashboardPanel.shiftAIFindings(document.uri.fsPath, contentChanges);
            if (!realTimeScanEnabled()) return;

            const key = document.uri.toString();
            const delay = vscode.workspace.getConfiguration('codered').get<number>('debounceDelay', 500);
            clearTimeout(pendingScans.get(key));
            pendingScans.set(key, setTimeout(() => {
                pendingScans.delete(key);
                scanDocument(document);
            }, delay));
        }),
        vscode.workspace.onDidSaveTextDocument(document => {
            if (document.uri.scheme === 'file') scanDocument(document);
        }),
        { dispose: () => pendingScans.forEach(timeout => clearTimeout(timeout)) }
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('codered.applyAIFix', async (uri: vscode.Uri, finding: ThreatFinding) => {
            try {
                if (await applyAIFix(uri, finding)) {
                    DashboardPanel.removeFinding(finding.id);
                    vscode.window.showInformationMessage('Codered: AI fix applied.');
                }
            } catch (e) {
                vscode.window.showErrorMessage(`Codered: AI fix failed: ${e instanceof Error ? e.message : e}`);
            }
        }),

        vscode.commands.registerCommand('codered.setApiKey', async () => {
            const provider = AIEngine.getProvider();
            const { label, keyUrl } = AI_PROVIDERS[provider];
            if (!keyUrl) {
                vscode.window.showInformationMessage(`Codered: ${label} does not need an API key.`);
                return;
            }
            const apiKey = await vscode.window.showInputBox({
                title: `Codered: ${label} API key`,
                prompt: 'Stored in VS Code secret storage. Leave empty to remove the saved key.',
                password: true,
                ignoreFocusOut: true
            });
            if (apiKey === undefined) return;
            try {
                await AIEngine.setApiKey(provider, apiKey);
                vscode.window.showInformationMessage(`Codered: ${label} API key ${apiKey.trim() ? 'saved' : 'removed'}.`);
            } catch (e) {
                vscode.window.showErrorMessage(`Codered: ${e instanceof Error ? e.message : e}`);
            }
        }),

        // The Explorer and editor menus pass the clicked file; the palette and keybinding pass nothing.
        vscode.commands.registerCommand('codered.scanFile', async (uri?: vscode.Uri) => {
            const target = uri ?? vscode.window.activeTextEditor?.document.uri;
            if (target?.scheme !== 'file') {
                vscode.window.showWarningMessage('Codered: Open a saved file to scan.');
                return;
            }
            try {
                const document = await vscode.workspace.openTextDocument(target);
                const findings = await scanDocument(document);
                vscode.window.showInformationMessage(`Codered: Scanned ${document.fileName}. Found ${findings.length} issue(s).`);
            } catch (e) {
                vscode.window.showErrorMessage(`Codered: Could not scan ${target.fsPath}: ${e instanceof Error ? e.message : e}`);
            }
        }),

        vscode.commands.registerCommand('codered.scanWorkspace', () => vscode.window.withProgress({
            location: vscode.ProgressLocation.Notification,
            title: 'Codered: Scanning workspace files...',
            cancellable: true
        }, async (progress, token) => {
            const files = (await vscode.workspace.findFiles(CODE_FILE_GLOB, CODE_FILE_EXCLUDE_GLOB))
                .filter(file => !isIgnoredWorkspacePath(file.fsPath));
            const scannedFiles: string[] = [];
            const findings: ThreatFinding[] = [];
            let failed = 0;
            let rulesFolder: string | undefined;

            for (const file of files) {
                if (token.isCancellationRequested) break;
                progress.report({ message: file.fsPath, increment: (1 / files.length) * 100 });
                try {
                    const folder = vscode.workspace.getWorkspaceFolder(file);
                    if (folder && folder.uri.toString() !== rulesFolder) {
                        await ruleDatabase.loadCustomWorkspaceRules(folder.uri);
                        rulesFolder = folder.uri.toString();
                    }
                    findings.push(...orchestrator.scanDocument(await vscode.workspace.openTextDocument(file)));
                    scannedFiles.push(file.fsPath);
                } catch (e) {
                    failed++;
                    console.error(`Codered: could not scan ${file.fsPath}`, e);
                }
            }

            DashboardPanel.replaceStaticFindings(scannedFiles, findings);
            vscode.window.showInformationMessage(
                `Codered: Workspace scan ${token.isCancellationRequested ? 'cancelled' : 'complete'}. ` +
                `Scanned ${scannedFiles.length} of ${files.length} file(s), found ${findings.length} issue(s).` +
                (failed > 0 ? ` ${failed} file(s) could not be read.` : '')
            );
        })),

        vscode.commands.registerCommand('codered.openDashboard', () => {
            DashboardPanel.createOrShow(context.extensionUri);
            if (DashboardPanel.getFindings().length === 0) {
                vscode.commands.executeCommand('codered.scanWorkspace');
            }
        }),

        vscode.commands.registerCommand('codered.scanDependencies', async () => {
            if (!vscode.workspace.getConfiguration('codered').get<boolean>('dependencyScanning.enabled', true)) {
                vscode.window.showInformationMessage('Codered: Dependency scanning is disabled in settings.');
                return;
            }
            const { vulnerabilities, failed, unresolved } = await dependencyScanner.scanWorkspace();
            DashboardPanel.setDependencies(vulnerabilities);
            const found = `Codered: Found ${vulnerabilities.length} known vulnerabilit${vulnerabilities.length === 1 ? 'y' : 'ies'} in dependencies.` +
                (unresolved > 0 ? ` Skipped ${unresolved} without a concrete version.` : '');
            if (failed > 0) {
                vscode.window.showWarningMessage(`${found} ${failed} lookup(s) failed, so this result is incomplete.`);
            } else {
                vscode.window.showInformationMessage(found);
            }
        }),

        vscode.commands.registerCommand('codered.showFixInfo', (info: string) => {
            vscode.window.showInformationMessage(`Codered Security Guidance: ${info}`);
        })
    );

    const openDocument = vscode.window.activeTextEditor?.document;
    if (openDocument?.uri.scheme === 'file' && realTimeScanEnabled()) {
        scanDocument(openDocument);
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
