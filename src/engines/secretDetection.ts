import * as vscode from 'vscode';
import { ThreatFinding, ThreatSeverity, ThreatCategory, QuickFixSuggestion } from '../core/types';
import { findCommentLines } from '../utils/helpers';

export const REDACTED = '[REDACTED_SECRET]';

const REPLACE_SUGGESTION = 'Replace hardcoded secret with an environment variable reference (e.g., process.env.SECRET_NAME) and store the actual secret in a secure vault or .env file.';

const PLACEHOLDER_WORDS = new Set([
    'your', 'my', 'the', 'a', 'an', 'test', 'testing', 'example', 'sample', 'dummy', 'fake', 'mock', 'placeholder',
    'changeme', 'change', 'me', 'replace', 'insert', 'enter', 'todo', 'fixme', 'here', 'value', 'string', 'redacted',
    'api', 'apikey', 'key', 'token', 'secret', 'password', 'access', 'auth', 'private'
]);

const UNQUOTED_LANGUAGES = new Set(['yaml', 'dockercompose', 'shellscript', 'properties', 'ini', 'toml', 'dotenv', 'dockerfile', 'bat']);
const UNQUOTED_SECRET = /^(\s*(?:(?:export|set|ENV|ARG|-)\s+)*[\w.-]*(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|private_?key)\s*[=:]\s*)([^\s'"#$<{%!&*|>[/][^\s'"(){}]{7,})\s*(?:#.*)?$/i;

interface SecretPattern {
    name: string;
    regex: RegExp;
    severity: ThreatSeverity;
    cweId: string;
    description: string;
    contextRegex?: RegExp;
}

export class SecretDetectionEngine {
    private patterns: SecretPattern[];

    constructor() {
        this.patterns = this.initializePatterns();
    }

    private initializePatterns(): SecretPattern[] {
        return [
            {
                name: 'AWS Access Key ID',
                regex: /AKIA[0-9A-Z]{16}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded AWS Access Key ID detected.'
            },
            {
                name: 'AWS Secret Access Key',
                regex: /[A-Za-z0-9/+=]{40}/g,
                contextRegex: /aws_?secret/i,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded AWS Secret Access Key detected.'
            },
            {
                name: 'GitHub Personal Access Token',
                regex: /gh[pousr]_[A-Za-z0-9]{36}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded GitHub Personal Access Token detected.'
            },
            {
                name: 'GitLab Token',
                regex: /glpat-[A-Za-z0-9-]{20}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded GitLab Token detected.'
            },
            {
                name: 'Slack Token',
                regex: /xox[bpors]-[A-Za-z0-9-]+/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded Slack Token detected.'
            },
            {
                name: 'Google API Key',
                regex: /AIza[0-9A-Za-z\-_]{35}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded Google API Key detected.'
            },
            {
                name: 'Stripe Key',
                regex: /[sp]k_live_[A-Za-z0-9]{24,}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded Stripe API Key detected.'
            },
            {
                name: 'Private Key',
                regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
                severity: ThreatSeverity.Critical,
                cweId: 'CWE-798',
                description: 'Hardcoded Private Key detected.'
            },
            {
                name: 'JWT Token',
                regex: /eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_.+/=]*/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded JWT Token detected.'
            },
            {
                name: 'Heroku API Key',
                regex: /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/g,
                contextRegex: /heroku/i,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded Heroku API Key detected.'
            },
            {
                name: 'Twilio Key',
                regex: /SK[0-9a-fA-F]{32}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded Twilio API Key detected.'
            },
            {
                name: 'SendGrid Key',
                regex: /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/g,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded SendGrid API Key detected.'
            },
            {
                name: 'Connection String',
                regex: /(?:mysql|postgresql|postgres|mongodb(?:\+srv)?|mssql|rediss?):\/\/[^:\s'"/]*:(?!\$\{|%s|<)[^@\s'"]+@[^\s'"]+/gi,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Database connection string with embedded credentials detected.'
            },
            // Generic patterns stay last so a specific match wins on the same text.
            {
                name: 'Generic Password/Key in Assignment',
                regex: /(?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|private_key)['"]?\s*[=:]\s*(['"])([^'"]{8,})\1/gi,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Hardcoded password or API key detected in assignment.'
            },
            {
                name: 'Generic API Key',
                regex: /(['"])([A-Za-z0-9]{32,})\1/g,
                contextRegex: /(?:api_?key|secret|token)/i,
                severity: ThreatSeverity.High,
                cweId: 'CWE-798',
                description: 'Potential hardcoded Generic API Key detected.'
            }
        ];
    }

    public scan(document: vscode.TextDocument, entropyThreshold?: number): ThreatFinding[] {
        return this.scanDocument(document.getText(), document.languageId, entropyThreshold);
    }

    public scanDocument(text: string, languageId: string, entropyThreshold: number = 4.5): ThreatFinding[] {
        const lines = text.split(/\r?\n/);
        const commentLines = findCommentLines(lines, languageId);
        const skip = lines.map((line, i) => commentLines[i] || this.isImport(line));

        // Most specific scanner first: a later finding that overlaps an accepted one is the same secret.
        const accepted: ThreatFinding[] = [];
        for (const finding of [
            ...this.scanWithPatterns(lines, skip),
            ...this.scanUnquotedAssignments(lines, skip, languageId),
            ...this.scanWithEntropy(lines, skip, entropyThreshold)
        ]) {
            const overlaps = accepted.some(other =>
                other.line === finding.line && finding.startCol < other.endCol && other.startCol < finding.endCol
            );
            if (!overlaps) accepted.push(finding);
        }
        return accepted;
    }

    /** Masks secrets (comments included) so the text can leave the machine. Line numbers are preserved. */
    public redact(text: string, languageId: string): string {
        const lines = text
            .replace(/(-----BEGIN [A-Z ]*PRIVATE KEY-----)([\s\S]*?)(-----END [A-Z ]*PRIVATE KEY-----)/g,
                (_, begin, body, end) => begin + body.replace(/[^\r\n]+/g, REDACTED) + end)
            .split('\n');
        const skip = lines.map(() => false);
        const findings = [
            ...this.scanWithPatterns(lines, skip),
            ...this.scanUnquotedAssignments(lines, skip, languageId),
            // Prose and SQL can have high entropy too; masking them would hide code from the model.
            ...this.scanWithEntropy(lines, skip, 4.5).filter(f => !/\s/.test(f.match || ''))
        ].filter(f => f.rule !== 'Private Key');

        findings.sort((a, b) => a.line - b.line || a.startCol - b.startCol);
        const ranges: { line: number; start: number; end: number }[] = [];
        for (const { line, startCol, endCol } of findings) {
            const last = ranges[ranges.length - 1];
            if (last && last.line === line && startCol <= last.end) last.end = Math.max(last.end, endCol);
            else ranges.push({ line, start: startCol, end: endCol });
        }
        for (const { line, start, end } of ranges.reverse()) {
            lines[line] = lines[line].slice(0, start) + REDACTED + lines[line].slice(end);
        }
        return lines.join('\n');
    }

    /** Config formats such as YAML and shell do not need quotes: `DB_PASSWORD=hunter2hunter2`. */
    private scanUnquotedAssignments(lines: string[], skip: boolean[], languageId: string): ThreatFinding[] {
        if (!UNQUOTED_LANGUAGES.has(languageId)) return [];
        const findings: ThreatFinding[] = [];
        lines.forEach((line, i) => {
            if (skip[i]) return;
            const match = UNQUOTED_SECRET.exec(line);
            if (!match || this.isLikelyFalsePositive(match[2])) return;
            findings.push(this.createFinding(
                'Generic Password/Key in Assignment', 'Hardcoded password or API key detected in assignment.',
                ThreatSeverity.High, i, match[1].length, match[2]
            ));
        });
        return findings;
    }

    private createFinding(
        rule: string, message: string, severity: ThreatSeverity, line: number, startCol: number, secret: string, cweId = 'CWE-798'
    ): ThreatFinding {
        const fix: QuickFixSuggestion = {
            title: 'Move secret to environment variable', description: REPLACE_SUGGESTION, isPreferred: true
        };
        return {
            rule,
            ruleName: rule,
            category: ThreatCategory.Secret,
            severity,
            message,
            line,
            startCol,
            endCol: startCol + secret.length,
            column: startCol,
            length: secret.length,
            match: secret.length > 100 ? secret.substring(0, 100) + '...' : secret,
            cweId,
            cwe: cweId,
            fix,
            quickFixes: [fix]
        };
    }

    private scanWithPatterns(lines: string[], skip: boolean[]): ThreatFinding[] {
        const findings: ThreatFinding[] = [];

        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            if (skip[i]) continue;

            for (const pattern of this.patterns) {
                if (pattern.contextRegex && !pattern.contextRegex.test(line)) continue;
                pattern.regex.lastIndex = 0;

                let match;
                while ((match = pattern.regex.exec(line)) !== null) {
                    // Patterns with a quoted value capture it in group 2.
                    const secret = match[2] || match[0];
                    if (this.isLikelyFalsePositive(secret)) continue;
                    const startCol = match[2] ? match.index + match[0].lastIndexOf(secret) : match.index;
                    findings.push(this.createFinding(
                        pattern.name, pattern.description, pattern.severity, i, startCol, secret, pattern.cweId
                    ));
                }
            }
        }

        return findings;
    }

    private scanWithEntropy(lines: string[], skip: boolean[], entropyThreshold: number): ThreatFinding[] {
        const findings: ThreatFinding[] = [];

        for (let i = 0; i < lines.length; i++) {
            if (skip[i]) continue;

            for (const { value, startCol } of this.extractStringLiterals(lines[i])) {
                if (this.isLikelyFalsePositive(value)) continue;

                const entropy = this.calculateEntropy(value);
                const isHex = /^[0-9a-fA-F]+$/.test(value);
                if ((entropy > entropyThreshold && value.length > 20) || (isHex && entropy > 3.0 && value.length >= 16)) {
                    findings.push(this.createFinding(
                        'High Entropy String', `Potential secret detected via entropy analysis (entropy: ${entropy.toFixed(2)}).`,
                        ThreatSeverity.Medium, i, startCol, value
                    ));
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
        
        for (const count of frequencies.values()) {
            const p = count / len;
            entropy -= p * Math.log2(p);
        }
        
        return entropy;
    }

    private isImport(line: string): boolean {
        const trimmed = line.trim();
        return trimmed.startsWith('import ') || trimmed.startsWith('require(') || /\bfrom ['"]/.test(trimmed);
    }

    private isLikelyFalsePositive(value: string): boolean {
        // Only a value made up entirely of placeholder words ("your-api-key") is a placeholder.
        // "myTestPass99!" merely contains one and is still a secret.
        const words = value.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
        if (words.length === 0 || words.every(word => PLACEHOLDER_WORDS.has(word) || /^x+$/.test(word))) return true;
        if (/EXAMPLE(?:KEY)?$/.test(value)) return true;
        if (/^(?:\$\{[^}]*\}|\{\{.*\}\}|\$\w+|%\w+%)$/.test(value)) return true;

        if (/^https?:\/\//.test(value) && !value.includes('@')) return true;
        if (!value.includes(' ') && (/^\.{1,2}\//.test(value) || /^[^:@]*\/[^:@]*\.(?:json|txt|jsx?|tsx?)$/.test(value))) return true;

        if (new Set(value).size === 1) return true;
        if (/^#[0-9a-fA-F]{3,8}$/.test(value)) return true;
        // Short prose such as a form label.
        return value.includes(' ') && value.length < 50 && /^[a-zA-Z][a-zA-Z\s.,:!?'*-]*$/.test(value);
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
