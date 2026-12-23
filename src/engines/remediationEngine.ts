import * as vscode from 'vscode';
import { ThreatFinding } from '../core/types';

export class RemediationEngine implements vscode.CodeActionProvider, vscode.CodeLensProvider {
    public static readonly providedCodeActionKinds = [
        vscode.CodeActionKind.QuickFix
    ];

    private findingsMap: Map<string, ThreatFinding[]> = new Map();
    private _onDidChangeCodeLenses: vscode.EventEmitter<void> = new vscode.EventEmitter<void>();
    public readonly onDidChangeCodeLenses: vscode.Event<void> = this._onDidChangeCodeLenses.event;

    public updateFindings(uri: string, findings: ThreatFinding[]): void {
        this.findingsMap.set(uri, findings);
        this._onDidChangeCodeLenses.fire();
    }

    public provideCodeLenses(document: vscode.TextDocument, token: vscode.CancellationToken): vscode.CodeLens[] {
        const lenses: vscode.CodeLens[] = [];
        const uriStr = document.uri.toString();
        const findings = this.findingsMap.get(uriStr) || [];

        for (const finding of findings) {
            const range = new vscode.Range(finding.line, 0, finding.line, 0);
            const cmd: vscode.Command = {
                title: '✨ Fix with ThreatLens AI',
                command: 'threatlens.applyAIFix',
                arguments: [document.uri, finding]
            };
            lenses.push(new vscode.CodeLens(range, cmd));
        }
        return lenses;
    }

    public provideCodeActions(
        document: vscode.TextDocument,
        range: vscode.Range | vscode.Selection,
        context: vscode.CodeActionContext,
        token: vscode.CancellationToken
    ): vscode.CodeAction[] {
        const actions: vscode.CodeAction[] = [];
        const uriStr = document.uri.toString();
        const findings = this.findingsMap.get(uriStr) || [];

        for (const diagnostic of context.diagnostics) {
            if (diagnostic.source !== 'ThreatLens') continue;

            const matchingFinding = findings.find(f => f.line === diagnostic.range.start.line);

            if (matchingFinding && matchingFinding.fix) {
                const action = new vscode.CodeAction(
                    `ThreatLens Fix: ${matchingFinding.fix.title}`,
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
                        command: 'threatlens.showFixInfo',
                        title: 'Show Fix Guidance',
                        arguments: [matchingFinding.fix.description]
                    };
                }

                actions.push(action);
            }

            if (matchingFinding) {
                const aiAction = new vscode.CodeAction(
                    `✨ Generate AI Fix with Ollama for ${matchingFinding.rule || 'this issue'}`,
                    vscode.CodeActionKind.QuickFix
                );
                aiAction.diagnostics = [diagnostic];
                aiAction.command = {
                    command: 'threatlens.applyAIFix',
                    title: 'Generate AI Fix with Ollama',
                    arguments: [document.uri, matchingFinding]
                };
                aiAction.isPreferred = false;
                actions.push(aiAction);
            }
        }

        return actions;
    }
}
