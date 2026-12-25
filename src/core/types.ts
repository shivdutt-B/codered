export enum ThreatSeverity {
    Critical = 'Critical',
    High = 'High',
    Medium = 'Medium',
    Low = 'Low',
    Info = 'Info'
}

export enum ThreatCategory {
    Secret = 'Secret',
    Vulnerability = 'Vulnerability',
    Dependency = 'Dependency',
    Configuration = 'Configuration'
}

export interface QuickFixSuggestion {
    title: string;
    replacement?: string;
    description?: string;
    isPreferred?: boolean;
}

export interface ThreatFinding {
    id?: string;
    rule: string;
    ruleId?: string;
    ruleName?: string;
    message: string;
    severity: ThreatSeverity;
    category: ThreatCategory;
    line: number;
    startCol: number;
    endCol: number;
    column?: number;
    length?: number;
    match?: string;
    /** The whole source line, for display. Not set for secrets. */
    snippet?: string;
    file?: string;
    cweId?: string;
    cwe?: string;
    owaspCategory?: string;
    fix?: QuickFixSuggestion;
    fixSuggestion?: string;
    quickFixes?: QuickFixSuggestion[];
    isAI?: boolean;
}

export interface SecurityRule {
    id: string;
    name: string;
    description: string;
    severity: ThreatSeverity;
    category: ThreatCategory;
    languages: string[];
    pattern: string;
    cweId?: string;
    owaspCategory?: string;
    fixSuggestion?: string;
    fix?: QuickFixSuggestion;
}

export interface DependencyVulnerability {
    id: string;
    packageName?: string;
    dependencyName?: string;
    currentVersion: string;
    vulnerableVersionRange?: string;
    severity: ThreatSeverity;
    cveId?: string;
    cve?: string;
    description: string;
    fixedVersion?: string;
    fileUri?: string;
}

export interface WorkspaceFile {
    path: string;
    relativePath: string;
    name: string;
    extension: string;
}

export type FileProcessingStatus = 'queued' | 'processing' | 'completed' | 'failed' | 'cancelled';

export interface FileProcessingItem {
    path: string;
    relativePath: string;
    name: string;
    status: FileProcessingStatus;
    findings: number;
    bySeverity: Record<string, number>;
    error?: string;
}
