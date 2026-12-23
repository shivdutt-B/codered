import * as vscode from 'vscode';
import { ThreatFinding, ThreatSeverity, ThreatCategory, QuickFixSuggestion } from '../core/types';

interface SecretPattern {
    name: string;
    regex: RegExp;
    severity: ThreatSeverity;
    cweId: string;
    description: string;
    fixSuggestion: string;
    contextRegex?: RegExp;
}

export class SecretDetectionEngine {
    private patterns: SecretPattern[];
    private entropyThreshold: number;

    constructor(entropyThreshold: number = 4.5) {
        this.entropyThreshold = entropyThreshold;
        this.patterns = this.initializePatterns();
    }

    private initializePatterns(): SecretPattern[] {
        const replaceSuggestion = 'Replace hardcoded secret with an environment variable reference (e.g., process.env.SECRET_NAME) and store the actual secret in a secure vault or .env file.';
        
        return [
            {
                name: 'AWS Access Key ID',
                regex: /AKIA[0-9A-Z]{16}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded AWS Access Key ID detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'AWS Secret Access Key',
                regex: /[A-Za-z0-9/+=]{40}/g,
                contextRegex: /aws_?secret/i,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded AWS Secret Access Key detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'GitHub Personal Access Token',
                regex: /gh[pousr]_[A-Za-z0-9]{36}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded GitHub Personal Access Token detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'GitLab Token',
                regex: /glpat-[A-Za-z0-9\-]{20}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded GitLab Token detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'Slack Token',
                regex: /xox[bpors]-[A-Za-z0-9-]+/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded Slack Token detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'Google API Key',
                regex: /AIza[0-9A-Za-z\-_]{35}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded Google API Key detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'Stripe Key',
                regex: /[sp]k_live_[A-Za-z0-9]{24,}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded Stripe API Key detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'Generic Password/Key in Assignment',
                regex: /(?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|private_key)\s*[=:]\s*(['"])([^'"]{8,})\1/gi,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded password or API key detected in assignment.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'Private Key',
                regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
                severity: ThreatSeverity.Critical,
                cweId: 'CWE-798',
                description: 'Hardcoded Private Key detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'JWT Token',
                regex: /eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_.+/=]*/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded JWT Token detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'Generic API Key',
                regex: /(['"])([A-Za-z0-9]{32,})\1/g,
                contextRegex: /(?:api_?key|secret|token)/i,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Potential hardcoded Generic API Key detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'Heroku API Key',
                regex: /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/g,
                contextRegex: /heroku/i,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded Heroku API Key detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'Twilio Key',
                regex: /SK[0-9a-fA-F]{32}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded Twilio API Key detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'SendGrid Key',
                regex: /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded SendGrid API Key detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'Firebase Config',
                regex: /(?:apiKey|authDomain|projectId|storageBucket|messagingSenderId|appId|measurementId)\s*:\s*['"][^'"]+['"]/g,
                severity: ThreatSeverity.Medium,
                cweId: 'CWE-200',
                description: 'Firebase configuration credentials detected.',
                fixSuggestion: replaceSuggestion
            },
            {
                name: 'Connection String',
                regex: /(?:mysql|postgresql|postgres|mongodb|mssql|redis):\/\/[^:]+:[^@]+@[^:]+:\d+\/[^\s'"]+/gi,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Database connection string with embedded credentials detected.',
                fixSuggestion: replaceSuggestion
            }
        ];
    }

    public scan(document: vscode.TextDocument): ThreatFinding[] {
        return this.scanDocument(document.getText(), document.languageId);
    }

    public scanDocument(text: string, languageId: string): ThreatFinding[] {
        const findings: ThreatFinding[] = [];
        
        findings.push(...this.scanWithPatterns(text));
        findings.push(...this.scanWithEntropy(text));
        
        const uniqueFindings = new Map<string, ThreatFinding>();
        for (const finding of findings) {
            const key = `${finding.line}-${finding.rule}-${finding.match}`;
            if (!uniqueFindings.has(key)) {
                uniqueFindings.set(key, finding);
            }
        }
        
        return Array.from(uniqueFindings.values());
    }

    private scanWithPatterns(text: string): ThreatFinding[] {
        const findings: ThreatFinding[] = [];
        const lines = text.split('\n');

        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            
            if (this.isCommentOrImport(line)) continue;

            for (const pattern of this.patterns) {
                pattern.regex.lastIndex = 0;
                
                let match;
                while ((match = pattern.regex.exec(line)) !== null) {
                    const matchedStr = match[0];
                    
                    if (this.isLikelyFalsePositive(matchedStr, line)) continue;
                    
                    if (pattern.contextRegex && !pattern.contextRegex.test(line)) {
                        continue;
                    }
                    
                    let displayMatch = matchedStr;
                    let column = match.index;
                    let length = matchedStr.length;
                    
                    if (match.length > 2 && match[2]) {
                       displayMatch = match[2];
                       column = line.indexOf(displayMatch, match.index);
                       length = displayMatch.length;
                    }
                    
                    if (displayMatch.length > 100) {
                        displayMatch = displayMatch.substring(0, 100) + '...';
                    }

                    const quickFix: QuickFixSuggestion = {
                        title: 'Move secret to environment variable',
                        description: pattern.fixSuggestion,
                        isPreferred: true
                    };

                    findings.push({
                        id: `SEC-${Math.random().toString(36).substring(2, 11)}`,
                        rule: pattern.name,
                        ruleName: pattern.name,
                        category: ThreatCategory.Secret,
                        severity: pattern.severity,
                        message: pattern.description,
                        line: i,
                        startCol: column,
                        endCol: column + length,
                        column: column,
                        length: length,
                        match: displayMatch,
                        cweId: pattern.cweId,
                        cwe: pattern.cweId,
                        fix: quickFix,
                        quickFixes: [quickFix]
                    });
                }
            }
        }

        return findings;
    }

    private scanWithEntropy(text: string): ThreatFinding[] {
        const findings: ThreatFinding[] = [];
        const lines = text.split('\n');

        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            
            if (this.isCommentOrImport(line)) continue;

            const literals = this.extractStringLiterals(line);
            
            for (const literal of literals) {
                const str = literal.value;
                
                if (this.isLikelyFalsePositive(str, line)) continue;

                const entropy = this.calculateEntropy(str);
                const isHex = /^[0-9a-fA-F]+$/.test(str);
                
                const isHighEntropy = (entropy > this.entropyThreshold && str.length > 20) || (isHex && entropy > 3.0 && str.length >= 16);

                if (isHighEntropy) {
                    const quickFix: QuickFixSuggestion = {
                        title: 'Extract hardcoded literal',
                        description: 'This string has high entropy and may be a hardcoded secret. Consider moving it to an environment variable.',
                        isPreferred: true
                    };

                    findings.push({
                        id: `SEC-ENT-${Math.random().toString(36).substring(2, 11)}`,
                        rule: 'High Entropy String',
                        ruleName: 'High Entropy String',
                        category: ThreatCategory.Secret,
                        severity: ThreatSeverity.Medium,
                        message: `Potential secret detected via entropy analysis (entropy: ${entropy.toFixed(2)}).`,
                        line: i,
                        startCol: literal.startCol,
                        endCol: literal.endCol,
                        column: literal.startCol,
                        length: literal.endCol - literal.startCol,
                        match: str.length > 100 ? str.substring(0, 100) + '...' : str,
                        cweId: 'CWE-798',
                        cwe: 'CWE-798',
                        fix: quickFix,
                        quickFixes: [quickFix]
                    });
                }
            }
        }

        return findings;
    }

    private calculateEntropy(str: string): number {
        if (!str || str.length === 0) return 0;
        
        const frequencies = new Map<string, number>();
        for (const char of str) {
            frequencies.set(char, (frequencies.get(char) || 0) + 1);
        }
        
        const len = str.length;
        let entropy = 0;
        
        for (const [_, count] of frequencies.entries()) {
            const p = count / len;
            entropy -= p * Math.log2(p);
        }
        
        return entropy;
    }

    private isCommentOrImport(line: string): boolean {
        const trimmed = line.trim();
        return trimmed.startsWith('//') || 
               trimmed.startsWith('#') || 
               trimmed.startsWith('/*') || 
               trimmed.startsWith('*') || 
               trimmed.startsWith('import ') || 
               trimmed.startsWith('require(') ||
               trimmed.includes('from \'') ||
               trimmed.includes('from "');
    }

    private isLikelyFalsePositive(str: string, line: string): boolean {
        const placeholders = ['your-api-key', 'todo', 'changeme', 'example', 'test', 'dummy', 'placeholder'];
        const lowerStr = str.toLowerCase();
        for (const ph of placeholders) {
            if (lowerStr.includes(ph)) return true;
        }

        if (str.startsWith('http://') || str.startsWith('https://')) {
            if (!str.includes('@')) return true;
        }
        
        if (str.includes('/') && !str.includes(' ') && (str.includes('.json') || str.includes('.txt') || str.includes('.js') || str.startsWith('./') || str.startsWith('../'))) {
            return true;
        }

        if (new Set(str).size === 1) return true;
        if (/^#[0-9a-fA-F]{3,8}$/.test(str)) return true;
        
        if (str.includes(' ') && str.length < 50) {
           if (!/[0-9]/.test(str) && !/[^a-zA-Z\s]/.test(str)) return true;
        }

        return false;
    }

    private extractStringLiterals(line: string): { value: string, startCol: number, endCol: number }[] {
        const literals: { value: string, startCol: number, endCol: number }[] = [];
        const regex = /(['"`])((?:\\\1|(?:(?!\1).))*)\1/g;
        
        let match;
        while ((match = regex.exec(line)) !== null) {
            if (match[2] && match[2].length > 0) {
                literals.push({
                    value: match[2],
                    startCol: match.index + 1,
                    endCol: match.index + 1 + match[2].length
                });
            }
        }
        
        return literals;
    }
}
