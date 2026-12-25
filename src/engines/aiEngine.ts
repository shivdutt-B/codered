import * as http from "http";
import * as https from "https";
import * as vscode from "vscode";
import { ThreatSeverity } from "../core/types";
import {
  AI_PROVIDERS,
  AIProviderId,
  AISettings,
  installedOllamaModels,
  isAIProviderId,
} from "./aiProviders";
import { removeEchoedOriginalLine } from "../utils/aiFix";
import { REDACTED, SecretDetectionEngine } from "./secretDetection";

// DeepSeek came first, so its key keeps the original name.
const secretName = (provider: AIProviderId) =>
  provider === "deepseek" ? "codered.apiKey" : `codered.apiKey.${provider}`;
// Formats where a secret can appear without quotes.
const CONFIG_FILE =
  /(?:^|[\\/.])(?:env(?:\.[\w-]+)?|ya?ml|sh|bash|bat|ini|toml|properties|dockerfile)$/i;

export interface AIFixAnalysis {
  explanation: string;
  replacement: string;
  originalLine: string;
}

export interface DeepScanFinding {
  rule: string;
  message: string;
  severity: ThreatSeverity;
  line: number;
  startCol: number;
  endCol: number;
  match: string;
}

export class AIEngine {
  private static readonly secretEngine = new SecretDetectionEngine();
  private static secrets?: vscode.SecretStorage;

  public static useSecretStorage(secrets: vscode.SecretStorage): void {
    this.secrets = secrets;
  }

  /** An empty key removes the saved one. */
  public static async setApiKey(
    provider: AIProviderId,
    apiKey: string,
  ): Promise<void> {
    if (!this.secrets) throw new Error("Secret storage is not available.");
    const key = apiKey.trim();
    if (/[^\x21-\x7e]/.test(key))
      throw new Error("That does not look like an API key.");
    if (key) await this.secrets.store(secretName(provider), key);
    else await this.secrets.delete(secretName(provider));
  }

  public static getProvider(): AIProviderId {
    const provider = vscode.workspace
      .getConfiguration("codered")
      .get<string>("aiProvider");
    return isAIProviderId(provider) ? provider : "deepseek";
  }

  private static getModel(provider: AIProviderId): string {
    const config = vscode.workspace.getConfiguration("codered");
    const { defaultModel, models } = AI_PROVIDERS[provider];
    if (provider === "ollama")
      return config.get<string>("ollamaModel")?.trim() || defaultModel;
    const model = config.get<Record<string, string>>("aiModels", {})[provider];
    return models.includes(model) ? model : defaultModel;
  }

  public static async getSettings(): Promise<AISettings> {
    const ids = Object.keys(AI_PROVIDERS) as AIProviderId[];
    return {
      provider: this.getProvider(),
      providers: await Promise.all(
        ids.map(async (id) => {
          const { label, defaultModel, models, keyUrl } = AI_PROVIDERS[id];
          const key = (await this.secrets?.get(secretName(id))) ?? "";
          return {
            id,
            label,
            defaultModel,
            keyUrl,
            model: this.getModel(id),
            models: id === "ollama" ? await installedOllamaModels() : models,
            hasKey: key !== "",
            // Too short to be real: showing 4 characters would give most of it away.
            keyHint: key.length >= 16 ? key.slice(-4) : "",
          };
        }),
      ),
    };
  }

  /** Sends a tiny request, without any code, to check the key and the model. */
  public static async testConnection(): Promise<void> {
    await this.requestLLM("Reply with the word OK.", 30000, false);
  }

  /** Masks detected secrets unless the model runs locally. */
  private static prepareSource(content: string, fileName: string): string {
    if (this.getProvider() === "ollama") return content;
    return this.secretEngine.redact(
      content,
      CONFIG_FILE.test(fileName) ? "properties" : "",
    );
  }

  public static async analyzeVulnerability(
    ruleName: string,
    message: string,
    fileContent: string,
    fileName: string,
    line: number,
    refinement?: string,
  ): Promise<AIFixAnalysis> {
    const sourceLines = fileContent.split(/\r?\n/);
    if (!Number.isInteger(line) || line < 0 || line >= sourceLines.length) {
      throw new Error(
        `The finding points to an invalid source line (${line}).`,
      );
    }
    const sourceLine = sourceLines[line];
    const promptContent = this.prepareSource(fileContent, fileName);
    const prompt = `You are a senior application security engineer reviewing one finding in a real source file.

Task: propose the smallest secure code change that fixes the finding. Use the complete file for context. Do not rewrite unrelated code, invent APIs, or change behavior that is not needed for the security fix.

Finding rule: ${ruleName}
Finding description: ${message}
Affected line (0-indexed): ${line}
${refinement ? `Developer's refinement request: ${refinement}\n` : ""}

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
- ${REDACTED} marks a secret that was masked before sending. Never include that marker in replacement.

<complete-file path="${fileName}">
${promptContent}
</complete-file>

<affected-line>
${promptContent.split(/\r?\n/)[line]}
</affected-line>`;

    const response = await this.requestLLM(prompt, 120000, true);
    const parsed = this.parseJsonObject(response);
    if (
      typeof parsed.explanation !== "string" ||
      typeof parsed.replacement !== "string"
    ) {
      throw new Error(
        "The AI model returned an incomplete fix. Expected explanation and replacement fields.",
      );
    }

    if (parsed.replacement.includes(REDACTED)) {
      throw new Error(
        "The proposed fix contains a masked secret, so it cannot be applied. Move the secret out of this line by hand.",
      );
    }

    return {
      explanation: parsed.explanation.trim(),
      replacement: removeEchoedOriginalLine(
        this.cleanCode(parsed.replacement),
        sourceLine,
      ),
      originalLine: sourceLine,
    };
  }

  public static async performDeepScan(
    fileContent: string,
    fileName: string,
    signal?: AbortSignal,
  ): Promise<DeepScanFinding[]> {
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
${REDACTED} marks a hardcoded secret that was masked before sending. The secret scanner already reports those.

<file path="${fileName}">
${this.prepareSource(fileContent, fileName)}
</file>`;

    const response = await this.requestLLM(prompt, 300000, false, signal);
    const parsed = this.unwrapArray(this.parseJsonValue(response));
    if (!parsed) {
      throw new Error(
        "The AI model returned an invalid deep-scan result; expected a JSON array.",
      );
    }

    return parsed
      .filter((item) => item && typeof item === "object")
      .map((item) => ({
        rule: typeof item.rule === "string" ? item.rule : "AI Insight",
        message:
          typeof item.message === "string"
            ? item.message
            : "AI detected a potential issue.",
        severity: this.parseSeverity(item.severity),
        line: Number.isFinite(item.line)
          ? Math.max(0, Math.floor(item.line))
          : 0,
        startCol: Number.isFinite(item.startCol)
          ? Math.max(0, Math.floor(item.startCol))
          : 0,
        endCol: Number.isFinite(item.endCol)
          ? Math.max(1, Math.floor(item.endCol))
          : 1,
        match: typeof item.match === "string" ? item.match : "",
      }));
  }

  /** Models sometimes wrap the array ({"findings": [...]}) or return a lone finding. */
  private static unwrapArray(value: any): any[] | undefined {
    if (Array.isArray(value)) return value;
    if (!value || typeof value !== "object") return undefined;
    const wrapped = Object.values(value).find(Array.isArray);
    if (wrapped) return wrapped;
    if (typeof value.rule === "string" || typeof value.message === "string")
      return [value];
    return Object.keys(value).length === 0 ? [] : undefined;
  }

  private static parseSeverity(value: unknown): ThreatSeverity {
    const name = String(value).toLowerCase();
    return (
      Object.values(ThreatSeverity).find((s) => s.toLowerCase() === name) ??
      ThreatSeverity.Medium
    );
  }

  private static async requestLLM(
    prompt: string,
    timeout: number,
    expectObject: boolean,
    signal?: AbortSignal,
  ): Promise<string> {
    const id = this.getProvider();
    const provider = AI_PROVIDERS[id];
    const model = this.getModel(id);
    const apiKey = await this.secrets?.get(secretName(id));
    if (provider.keyUrl && !apiKey) {
      throw new Error(
        `No ${provider.label} API key set. Add one in the dashboard under Settings, or run "Codered: Set AI API Key".`,
      );
    }

    const payload = await this.postJson(
      provider.label,
      provider.url(model),
      provider.body(model, prompt, expectObject),
      provider.headers(apiKey ?? ""),
      timeout,
      signal,
    );
    const text = provider.read(payload);
    if (typeof text !== "string" || !text.trim())
      throw new Error(`${provider.label} returned no response text.`);
    return text;
  }

  private static postJson(
    provider: string,
    url: string,
    body: unknown,
    headers: Record<string, string>,
    timeout: number,
    signal?: AbortSignal,
  ): Promise<any> {
    const requestData = JSON.stringify(body);
    return new Promise((resolve, reject) => {
      const req = (url.startsWith("https:") ? https : http).request(
        url,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(requestData),
            ...headers,
          },
          timeout,
          signal,
        },
        (res) => {
          let data = "";
          res.setEncoding("utf8");
          res.on("data", (chunk) => (data += chunk));
          res.on("error", reject);
          res.on("end", () => {
            if (res.statusCode !== 200) {
              reject(
                new Error(
                  `${provider} API error: ${res.statusCode} ${this.errorDetail(data) || res.statusMessage || ""}`.trim(),
                ),
              );
              return;
            }
            try {
              resolve(JSON.parse(data));
            } catch {
              reject(
                new Error(`Could not parse the response from ${provider}.`),
              );
            }
          });
        },
      );

      // Only the first rejection counts, so the timeout message wins over the error destroy() causes.
      req.on("error", (error) =>
        reject(
          new Error(
            // A failed connection to several addresses has an empty message, only a code.
            `Could not connect to ${provider}. ${error.message || (error as NodeJS.ErrnoException).code || ""}`.trim(),
          ),
        ),
      );
      req.on("timeout", () => {
        reject(
          new Error(
            `${provider} timed out. The model may be busy or the file may be too large.`,
          ),
        );
        req.destroy();
      });
      req.write(requestData);
      req.end();
    });
  }

  /** All providers explain errors as {"error": {"message"}}, except Ollama with {"error": "..."}. */
  private static errorDetail(body: string): string {
    try {
      const { error } = JSON.parse(body);
      const message = typeof error === "string" ? error : error?.message;
      return typeof message === "string" ? message.slice(0, 300) : "";
    } catch {
      return "";
    }
  }

  private static parseJsonValue(response: string): any {
    const cleaned = response
      .trim()
      .replace(/^```(?:json)?\s*/i, "")
      .replace(/\s*```$/i, "")
      .trim();
    try {
      return JSON.parse(cleaned);
    } catch {
      const candidates = [cleaned.indexOf("["), cleaned.indexOf("{")].filter(
        (index) => index >= 0,
      );
      const first = candidates.length ? Math.min(...candidates) : -1;
      const last = Math.max(cleaned.lastIndexOf("]"), cleaned.lastIndexOf("}"));
      if (first >= 0 && last > first) {
        return JSON.parse(cleaned.slice(first, last + 1));
      }
      throw new Error("The AI model did not return valid JSON.");
    }
  }

  private static parseJsonObject(response: string): Record<string, any> {
    const value = this.parseJsonValue(response);
    if (!value || Array.isArray(value) || typeof value !== "object") {
      throw new Error("The AI model returned JSON in the wrong shape.");
    }
    return value;
  }

  private static cleanCode(value: string): string {
    return value
      .replace(/^```[a-z0-9_-]*\s*/i, "")
      .replace(/\s*```$/i, "")
      .trim();
  }
}
