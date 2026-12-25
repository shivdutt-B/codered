import * as vscode from 'vscode';
import { ThreatFinding, ThreatSeverity } from './types';
import { SecretDetectionEngine } from '../engines/secretDetection';
import { VulnerabilityEngine } from '../engines/vulnerabilityDetection';
import { isIgnoredWorkspacePath } from './workspaceFiles';

const SEVERITY_ORDER: ThreatSeverity[] = [
    ThreatSeverity.Critical,
    ThreatSeverity.High,
    ThreatSeverity.Medium,
    ThreatSeverity.Low,
    ThreatSeverity.Info
];

export class ScanOrchestrator {
    constructor(
        private secretDetectionEngine: SecretDetectionEngine,
        private vulnerabilityEngine: VulnerabilityEngine
    ) {}

    public scanDocument(document: vscode.TextDocument): ThreatFinding[] {
        if (isIgnoredWorkspacePath(document.fileName)) return [];

        const config = vscode.workspace.getConfiguration('codered');
        const minSeverityIndex = Math.max(0, SEVERITY_ORDER.indexOf(
            config.get<ThreatSeverity>('severityThreshold', ThreatSeverity.Info)
        ));

        const secretFindings = config.get<boolean>('secretDetection.enabled', true)
            ? this.secretDetectionEngine.scan(document, config.get<number>('entropyThreshold', 4.5))
            : [];
        const vulnerabilityFindings = config.get<boolean>('vulnerabilityDetection.enabled', true)
            ? this.vulnerabilityEngine.scan(document)
            : [];

        const file = document.uri.fsPath;
        return [...secretFindings, ...vulnerabilityFindings]
            .filter(f => SEVERITY_ORDER.indexOf(f.severity) <= minSeverityIndex)
            .map(f => ({
                ...f,
                file,
                // Unique across files, and stable between scans so the dashboard keeps its rows.
                id: `${f.ruleId || f.rule}:${file}:${f.line}:${f.startCol}`
            }));
    }
}

export function toDiagnostic(finding: ThreatFinding): vscode.Diagnostic {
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
