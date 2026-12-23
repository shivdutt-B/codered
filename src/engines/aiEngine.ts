import * as http from 'http';
import * as vscode from 'vscode';
import { removeEchoedOriginalLine } from '../utils/aiFix';

export interface AIFixAnalysis {
  explanation: string;
  replacement: string;
  originalLine: string;
}

type OllamaJsonFormat = 'json' | Record<string, unknown>;

export class AIEngine {
  private static readonly OLLAMA_URL = 'http://localhost:11434/api/generate';
  private static readonly DEEP_SCAN_SCHEMA: Record<string, unknown> = {
    type: 'array',
    items: {
      type: 'object',
      additionalProperties: false,
      properties: {
        rule: { type: 'string' },
        message: { type: 'string' },
        severity: { type: 'string', enum: ['Critical', 'High', 'Medium', 'Low'] },
        line: { type: 'integer' },
        startCol: { type: 'integer' },
        endCol: { type: 'integer' },
        match: { type: 'string' }
      },
      required: ['rule', 'message', 'severity', 'line', 'startCol', 'endCol', 'match']
    }
  };

  public static async analyzeVulnerability(
    ruleName: string,
    message: string,
    fileContent: string,
    fileName: string,
    line: number,
    refinement?: string
  ): Promise<AIFixAnalysis> {
    const sourceLines = fileContent.split(/\r?\n/);
    if (!Number.isInteger(line) || line < 0 || line >= sourceLines.length) {
      throw new Error(`The finding points to an invalid source line (${line}).`);
    }
    const sourceLine = sourceLines[line];
    const prompt = `You are a senior application security engineer reviewing one finding in a real source file.

Task: propose the smallest secure code change that fixes the finding. Use the complete file for context. Do not rewrite unrelated code, invent APIs, or change behavior that is not needed for the security fix.

Finding rule: ${ruleName}
Finding description: ${message}
Affected line (0-indexed): ${line}
${refinement ? `Developer's refinement request: ${refinement}\n` : ''}

Return ONLY one valid JSON object with exactly these string fields:
{
  "explanation": "A short plain-text explanation of the risk and the chosen fix.",
  "replacement": "Only the replacement source code for the affected line or contiguous affected lines.",
  "originalLine": "The affected source line as it appears in the file, or an empty string if reproducing it would expose sensitive data."
}

Rules for replacement:
- Return source code only: no Markdown fences, headings, labels, or explanations.
- Do not add comments. Comments are not a fix and must not be included.
- Preserve the file's language, indentation style, and valid syntax.
- Prefer a minimal replacement. Replace only the affected line. If an import is required, include only that import and the replacement statement; never return the surrounding function, class, or the complete file.
- Never copy the affected line into replacement. Return only the new secure source that should occupy its place; the editor removes the affected line for you.
- Do not duplicate a function/class definition or include code that already appears outside the replacement block.
- The replacement must be valid when inserted at the affected line. The application uses the source file itself as the authoritative original line, so you may redact originalLine when it contains sensitive data.
- If the finding is a false positive, return the original line unchanged and explain why.
- Never expose or reproduce a detected secret. Replace it with a secure configuration or secret-manager lookup.

<complete-file path="${fileName}">
${fileContent}
</complete-file>

<affected-line>
${sourceLine}
</affected-line>`;

    const response = await this.requestOllama(prompt, 120000, 'json');
    const parsed = this.parseJsonObject(response);
    if (typeof parsed.explanation !== 'string' || typeof parsed.replacement !== 'string') {
      throw new Error('Ollama returned an incomplete fix. Expected explanation and replacement fields.');
    }

    return {
      explanation: parsed.explanation.trim(),
      replacement: removeEchoedOriginalLine(this.cleanCode(parsed.replacement), sourceLine),
      originalLine: sourceLine
    };
  }

  public static async generateFixCode(
    ruleName: string,
    message: string,
    fileContent: string,
    fileName: string,
    line: number
  ): Promise<string> {
    const result = await this.analyzeVulnerability(ruleName, message, fileContent, fileName, line);
    return result.replacement;
  }

  public static async performDeepScan(fileContent: string, fileName: string): Promise<any[]> {
    const prompt = `You are a senior application security auditor. Analyze the complete source file below for actionable security vulnerabilities, insecure coding practices, and exploitable logic flaws.

Return ONLY a valid JSON array. Do not return Markdown, commentary, or an object wrapping the array.
Each array item must contain exactly:
{
  "rule": "short rule name",
  "message": "specific explanation and impact",
  "severity": "Critical" | "High" | "Medium" | "Low",
  "line": 0,
  "startCol": 0,
  "endCol": 1,
  "match": "short source excerpt from the affected line"
}

Line numbers are 0-indexed. Only report findings supported by the source. Do not report style preferences, missing comments, or vague possibilities. If there are no actionable findings, return [].

<file path="${fileName}">
${fileContent}
</file>`;

    const response = await this.requestOllama(prompt, 180000, AIEngine.DEEP_SCAN_SCHEMA);
    const parsed = this.parseJsonValue(response);
    if (!Array.isArray(parsed)) {
      throw new Error('Ollama returned an invalid deep-scan result; expected a JSON array.');
    }

    return parsed.filter(item => item && typeof item === 'object').map(item => ({
      rule: typeof item.rule === 'string' ? item.rule : 'AI Insight',
      message: typeof item.message === 'string' ? item.message : 'AI detected a potential issue.',
      severity: typeof item.severity === 'string' ? item.severity : 'Medium',
      line: Number.isFinite(item.line) ? Math.max(0, Math.floor(item.line)) : 0,
      startCol: Number.isFinite(item.startCol) ? Math.max(0, Math.floor(item.startCol)) : 0,
      endCol: Number.isFinite(item.endCol) ? Math.max(1, Math.floor(item.endCol)) : 1,
      match: typeof item.match === 'string' ? item.match : ''
    }));
  }

  private static async requestOllama(prompt: string, timeout: number, jsonFormat: OllamaJsonFormat): Promise<string> {
    const model = vscode.workspace.getConfiguration('threatlens').get<string>('ollamaModel', 'gemma4:e2b');
    const requestData = JSON.stringify({ model, prompt, stream: false, format: jsonFormat });

    return new Promise((resolve, reject) => {
      let settled = false;
      const fail = (error: string) => {
        if (!settled) {
          settled = true;
          reject(new Error(error));
        }
      };

      const req = http.request(this.OLLAMA_URL, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(requestData)
        },
        timeout
      }, res => {
        let data = '';
        res.setEncoding('utf8');
        res.on('data', chunk => data += chunk);
        res.on('end', () => {
          if (res.statusCode !== 200) {
            fail(`Ollama API error: ${res.statusCode} ${res.statusMessage || ''}`.trim());
            return;
          }
          try {
            const payload = JSON.parse(data);
            if (typeof payload.response !== 'string') {
              fail('Ollama returned no response text.');
              return;
            }
            settled = true;
            resolve(payload.response);
          } catch {
            fail('Could not parse the response from Ollama.');
          }
        });
      });

      req.on('error', error => fail(`Could not connect to Ollama at localhost:11434. ${error.message}`));
      req.on('timeout', () => {
        req.destroy();
        fail('Ollama timed out. The model may still be loading or the file may be too large.');
      });
      req.write(requestData);
      req.end();
    });
  }

  private static parseJsonValue(response: string): any {
    const cleaned = response.trim().replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/i, '').trim();
    try {
      return JSON.parse(cleaned);
    } catch {
      const candidates = [cleaned.indexOf('['), cleaned.indexOf('{')].filter(index => index >= 0);
      const first = candidates.length ? Math.min(...candidates) : -1;
      const last = Math.max(cleaned.lastIndexOf(']'), cleaned.lastIndexOf('}'));
      if (first >= 0 && last > first) {
        return JSON.parse(cleaned.slice(first, last + 1));
      }
      throw new Error('Ollama did not return valid JSON.');
    }
  }

  private static parseJsonObject(response: string): Record<string, any> {
    const value = this.parseJsonValue(response);
    if (!value || Array.isArray(value) || typeof value !== 'object') {
      throw new Error('Ollama returned JSON in the wrong shape.');
    }
    return value;
  }

  private static cleanCode(value: string): string {
    return value.replace(/^```[a-z0-9_-]*\s*/i, '').replace(/\s*```$/i, '').trim();
  }
}
