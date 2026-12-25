import * as vscode from 'vscode';

export function removeEchoedOriginalLine(replacement: string, originalLine: string): string {
  const normalized = replacement.replace(/\r\n/g, '\n').trim();
  const original = originalLine.trim();
  if (!normalized || !original) return normalized;

  const lines = normalized.split('\n');
  const meaningfulLines = lines.filter(sourceLine => sourceLine.trim().length > 0);
  const nonEchoLines = meaningfulLines.filter(sourceLine => sourceLine.trim() !== original);

  return nonEchoLines.length > 0
    ? nonEchoLines.join('\n').trim()
    : normalized;
}

export function createSafeLineReplacement(
  document: vscode.TextDocument,
  line: number,
  replacement: string,
  originalLine?: string
): { range: vscode.Range; text: string } {
  if (!Number.isInteger(line) || line < 0 || line >= document.lineCount) {
    throw new Error(`The finding points to an invalid line (${line}).`);
  }
  if (!replacement || !replacement.trim()) {
    throw new Error('The proposed replacement was empty. Nothing was applied.');
  }

  const currentLine = document.lineAt(line).text;
  if (typeof originalLine === 'string' && currentLine !== originalLine) {
    throw new Error('The source file changed after the AI fix was generated. Generate the fix again.');
  }

  const currentIndent = currentLine.match(/^\s*/)?.[0] || '';
  const cleanedReplacement = removeEchoedOriginalLine(replacement, currentLine);
  if (!cleanedReplacement) {
    throw new Error('The proposed replacement was empty after removing the echoed vulnerable line.');
  }
  const lines = cleanedReplacement.split('\n');
  const nonEmptyLines = lines.filter(sourceLine => sourceLine.trim().length > 0);
  const commonIndent = nonEmptyLines.length > 0
    ? Math.min(...nonEmptyLines.map(sourceLine => sourceLine.match(/^\s*/)?.[0].length || 0))
    : 0;

  const text = lines.map(sourceLine => {
    if (!sourceLine.trim()) return '';
    return currentIndent + sourceLine.slice(commonIndent).trimEnd();
  }).join('\n');

  if (text === currentLine.trimEnd()) {
    throw new Error('The proposed fix is identical to the current code, so there is nothing to apply. The finding may be a false positive.');
  }

  const declarationPattern = /^(?:async\s+)?(?:def|class|function)\b/;
  const currentLineIsDeclaration = declarationPattern.test(currentLine.trim());
  if (!currentLineIsDeclaration && lines.some(sourceLine => declarationPattern.test(sourceLine.trim()))) {
    throw new Error('The AI returned an enclosing function or class instead of a line-level patch. Generate the fix again.');
  }

  if (
    lines.length === 1 &&
    line + 1 < document.lineCount &&
    document.lineAt(line + 1).text.trim() === text.trim()
  ) {
    const nextLine = document.lineAt(line + 1);
    return {
      range: new vscode.Range(line, 0, line + 1, nextLine.text.length),
      text
    };
  }

  return { range: document.lineAt(line).range, text };
}
