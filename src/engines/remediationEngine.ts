import * as vscode from 'vscode';
import { ThreatFinding } from '../core/types';
import { createSafeLineReplacement } from '../utils/aiFix';
import { AIEngine } from './aiEngine';

export class RemediationEngine implements vscode.CodeActionProvider, vscode.CodeLensProvider {
    public static readonly providedCodeActionKinds = [
        vscode.CodeActionKind.QuickFix
    ];

    private findingsMap: Map<string, ThreatFinding[]> = new Map();
    private _onDidChangeCodeLenses: vscode.EventEmitter<void> = new vscode.EventEmitter<void>();
    public readonly onDidChangeCodeLenses: vscode.Event<void> = this._onDidChangeCodeLenses.event;

    /** Keyed by document URI. */
    public setFindings(findings: Map<string, ThreatFinding[]>): void {
        this.findingsMap = findings;
        this._onDidChangeCodeLenses.fire();
    }

    public provideCodeLenses(document: vscode.TextDocument): vscode.CodeLens[] {
        const lenses: vscode.CodeLens[] = [];
        const uriStr = document.uri.toString();
        const findings = this.findingsMap.get(uriStr) || [];

        for (const finding of findings) {
            const range = new vscode.Range(finding.line, 0, finding.line, 0);
            const cmd: vscode.Command = {
                title: '✨ Fix with Codered AI',
                command: 'codered.applyAIFix',
                arguments: [document.uri, finding]
            };
            lenses.push(new vscode.CodeLens(range, cmd));
        }
        return lenses;
    }

    public provideCodeActions(
        document: vscode.TextDocument,
        range: vscode.Range | vscode.Selection,
        context: vscode.CodeActionContext
    ): vscode.CodeAction[] {
        const actions: vscode.CodeAction[] = [];
        const uriStr = document.uri.toString();
        const findings = this.findingsMap.get(uriStr) || [];

        for (const diagnostic of context.diagnostics) {
            if (diagnostic.source !== 'Codered') continue;

            const matchingFinding = findings.find(f =>
                f.line === diagnostic.range.start.line &&
                f.startCol === diagnostic.range.start.character &&
                f.message === diagnostic.message
            );

            if (matchingFinding && matchingFinding.fix) {
                const action = new vscode.CodeAction(
                    `Codered Fix: ${matchingFinding.fix.title}`,
                    vscode.CodeActionKind.QuickFix
                );
                action.diagnostics = [diagnostic];
                action.isPreferred = matchingFinding.fix.isPreferred ?? true;

                if (matchingFinding.fix.replacement !== undefined) {
                    const edit = new vscode.WorkspaceEdit();
                    edit.replace(document.uri, diagnostic.range, matchingFinding.fix.replacement);
                    action.edit = edit;
                } else if (matchingFinding.fix.description) {
                    action.command = {
                        command: 'codered.showFixInfo',
                        title: 'Show Fix Guidance',
                        arguments: [matchingFinding.fix.description]
                    };
                }

                actions.push(action);
            }

            if (matchingFinding) {
                const aiAction = new vscode.CodeAction(
                    `✨ Generate AI Fix for ${matchingFinding.rule || 'this issue'}`,
                    vscode.CodeActionKind.QuickFix
                );
                aiAction.diagnostics = [diagnostic];
                aiAction.command = {
                    command: 'codered.applyAIFix',
                    title: 'Generate AI Fix',
                    arguments: [document.uri, matchingFinding]
                };
                aiAction.isPreferred = false;
                actions.push(aiAction);
            }
        }

        return actions;
    }
}

/** Generates a fix and applies it once the user has reviewed it. Returns false if they declined. */
export async function applyAIFix(uri: vscode.Uri, finding: ThreatFinding): Promise<boolean> {
    const document = await vscode.workspace.openTextDocument(uri);
    const analysis = await vscode.window.withProgress({
        location: vscode.ProgressLocation.Notification,
        title: 'Codered: Generating AI fix...',
        cancellable: false
    }, () => AIEngine.analyzeVulnerability(
        finding.rule || finding.ruleName || 'Unknown',
        finding.message,
        document.getText(),
        document.fileName,
        finding.line
    ));

    const { range, text } = createSafeLineReplacement(document, finding.line, analysis.replacement, analysis.originalLine);
    const reviewedVersion = document.version;
    // Not WorkspaceEdit's needsConfirmation: that preview starts unticked, so "Apply" would silently do nothing.
    const choice = await vscode.window.showInformationMessage(`Apply this AI fix to line ${finding.line + 1}?`, {
        modal: true,
        detail: `${analysis.explanation}\n\nBefore:\n${document.getText(range)}\n\nAfter:\n${text}`
    }, 'Apply Fix');
    if (choice !== 'Apply Fix') return false;
    if (document.version !== reviewedVersion) throw new Error('The file changed during the review. Generate the fix again.');

    const edit = new vscode.WorkspaceEdit();
    edit.replace(uri, range, text);
    if (!await vscode.workspace.applyEdit(edit)) throw new Error('VS Code rejected the edit.');
    await document.save();
    return true;
}
