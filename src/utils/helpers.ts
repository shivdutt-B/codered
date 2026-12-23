import * as vscode from 'vscode';
import { ThreatSeverity } from '../core/types';

export function debounce<T extends (...args: any[]) => any>(func: T, wait: number): T {
  let timeout: NodeJS.Timeout | null = null;
  return function(this: any, ...args: any[]) {
    const context = this;
    if (timeout) {
      clearTimeout(timeout);
    }
    timeout = setTimeout(() => {
      func.apply(context, args);
    }, wait);
  } as T;
}

export function isCommentLine(line: string, languageId: string): boolean {
  const trimmed = line.trim();
  switch (languageId) {
    case 'javascript':
    case 'typescript':
    case 'javascriptreact':
    case 'typescriptreact':
    case 'java':
    case 'c':
    case 'cpp':
    case 'csharp':
      return trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*');
    case 'python':
    case 'ruby':
    case 'shellscript':
      return trimmed.startsWith('#');
    case 'html':
    case 'xml':
      return trimmed.startsWith('<!--');
    default:
      return false;
  }
}

export function getLanguageFromId(languageId: string): string {
  const map: Record<string, string> = {
    'javascript': 'JavaScript',
    'typescript': 'TypeScript',
    'python': 'Python',
    'java': 'Java',
    'ruby': 'Ruby',
    'go': 'Go'
  };
  return map[languageId] || languageId;
}

export function severityToDiagnosticSeverity(severity: ThreatSeverity): vscode.DiagnosticSeverity {
  switch (severity) {
    case ThreatSeverity.Critical:
    case ThreatSeverity.High:
      return vscode.DiagnosticSeverity.Error;
    case ThreatSeverity.Medium:
      return vscode.DiagnosticSeverity.Warning;
    case ThreatSeverity.Low:
    case ThreatSeverity.Info:
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

export function formatCweLink(cweId: string): string {
  const idStr = cweId.replace(/^CWE-/, '');
  return `[${cweId}](https://cwe.mitre.org/data/definitions/${idStr}.html)`;
}
