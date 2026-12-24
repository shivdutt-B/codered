import * as vscode from 'vscode';
import { ThreatFinding, ThreatSeverity } from './types';
import { SecretDetectionEngine } from '../engines/secretDetection';
import { VulnerabilityEngine } from '../engines/vulnerabilityDetection';
import { RemediationEngine } from '../engines/remediationEngine';
import { isIgnoredWorkspacePath } from './workspaceFiles';

const SEVERITY_ORDER: ThreatSeverity[] = [
    ThreatSeverity.Critical,
    ThreatSeverity.High,
    ThreatSeverity.Medium,
    ThreatSeverity.Low,
    ThreatSeverity.Info
];

export class ScanOrchestrator {
    private lastFindings: ThreatFinding[] = [];

    constructor(
        private secretDetectionEngine: SecretDetectionEngine,
        private vulnerabilityEngine: VulnerabilityEngine,
        private remediationEngine: RemediationEngine,
        private statusBarItem: vscode.StatusBarItem
    ) {}

    public async scanDocument(document: vscode.TextDocument): Promise<vscode.Diagnostic[]> {
        if (isIgnoredWorkspacePath(document.fileName)) {
            this.lastFindings = [];
            this.updateStatusBar(0);
            return [];
        }

        const config = vscode.workspace.getConfiguration('codered');
        const minSeverityIndex = Math.max(0, SEVERITY_ORDER.indexOf(
            config.get<ThreatSeverity>('severityThreshold', ThreatSeverity.Info)
        ));

        const secretFindings = config.get<boolean>('secretDetection.enabled', true)
            ? this.secretDetectionEngine.scan(document)
            : [];
        const vulnerabilityFindings = config.get<boolean>('vulnerabilityDetection.enabled', true)
            ? this.vulnerabilityEngine.scan(document)
            : [];

        const filePath = document.uri.fsPath;
        const allFindings = [...secretFindings, ...vulnerabilityFindings]
            .filter(f => SEVERITY_ORDER.indexOf(f.severity) <= minSeverityIndex)
            .map(f => ({
                ...f,
                file: filePath
            }));

        this.lastFindings = allFindings;
        this.remediationEngine.updateFindings(document.uri.toString(), allFindings);
        
        this.updateStatusBar(allFindings.length);
        
        return allFindings.map(finding => this.mapFindingToDiagnostic(finding));
    }

    public getLastFindings(): ThreatFinding[] {
        return this.lastFindings;
    }

    private updateStatusBar(count: number): void {
        if (count > 0) {
            this.statusBarItem.text = `$(shield) ${count} Threat(s)`;
            this.statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
        } else {
            this.statusBarItem.text = `$(check) Codered: Clean`;
            this.statusBarItem.backgroundColor = undefined;
        }
        this.statusBarItem.show();
    }

    private mapFindingToDiagnostic(finding: ThreatFinding): vscode.Diagnostic {
        const range = new vscode.Range(
            new vscode.Position(finding.line, finding.startCol),
            new vscode.Position(finding.line, finding.endCol)
        );

        let severity = vscode.DiagnosticSeverity.Information;
        switch (finding.severity) {
            case ThreatSeverity.Critical:
            case ThreatSeverity.High:
                severity = vscode.DiagnosticSeverity.Error;
                break;
            case ThreatSeverity.Medium:
                severity = vscode.DiagnosticSeverity.Warning;
                break;
            case ThreatSeverity.Low:
            case ThreatSeverity.Info:
                severity = vscode.DiagnosticSeverity.Information;
                break;
        }

        const diagnostic = new vscode.Diagnostic(range, finding.message, severity);
        diagnostic.source = 'Codered';
        diagnostic.code = finding.cweId || finding.rule;
        
        return diagnostic;
    }
}
