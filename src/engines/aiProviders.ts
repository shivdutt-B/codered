export type AIProviderId = "deepseek" | "openai" | "gemini" | "claude" | "ollama";

/** How to talk to one provider. `read` returns the reply text, or throws if there is no complete reply. */
interface AIProvider {
  label: string;
  defaultModel: string;
  /** The models that can be chosen. Keep the list in package.json (codered.aiModels) the same. */
  models: string[];
  /** Where to create a key. Missing for providers that need none. */
  keyUrl?: string;
  url: (model: string) => string;
  headers: (apiKey: string) => Record<string, string>;
  body: (model: string, prompt: string, expectObject: boolean) => unknown;
  read: (payload: any) => string;
}

const CUT_OFF = "The reply was cut off because it was too long. Try a smaller file.";
const refused = (reason?: string) =>
  `The model declined this request${reason ? ` (${reason})` : ""}. Try another file or provider.`;
const bearer = (apiKey: string) => ({ Authorization: `Bearer ${apiKey}` });

// These Claude models accept an effort level and can hand a declined request to another model.
// That matters here, because security code can trip their safety checks.
const CLAUDE_WITH_FALLBACK =
  /^claude-(?:fable-5-[12]|opus-5(?:-[56])?|sonnet-5-[56])$/;

export const AI_PROVIDERS: Record<AIProviderId, AIProvider> = {
  deepseek: {
    label: "DeepSeek",
    defaultModel: "deepseek-flash",
    models: ["deepseek-flash", "deepseek-v4-pro"],
    keyUrl: "https://platform.deepseek.com/api_keys",
    url: () => "https://api.deepseek.com/chat/completions",
    headers: bearer,
    body: (model, prompt) => ({
      model,
      messages: [{ role: "user", content: prompt }],
      stream: false,
    }),
    read: (payload) => {
      const choice = payload?.choices?.[0];
      if (choice?.finish_reason === "length") throw new Error(CUT_OFF);
      if (choice?.finish_reason === "content_filter")
        throw new Error(refused());
      return choice?.message?.content;
    },
  },

  openai: {
    label: "OpenAI",
    defaultModel: "gpt-6.2-sol",
    models: ["gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna"],
    keyUrl: "https://platform.openai.com/api-keys",
    url: () => "https://api.openai.com/v1/responses",
    headers: bearer,
    // Responses are kept for 30 days unless store is false.
    body: (model, prompt) => ({ model, input: prompt, store: false }),
    read: (payload) => {
      const parts = (payload?.output ?? [])
        .filter((item: any) => item.type === "message")
        .flatMap((item: any) => item.content ?? []);
      const refusal = parts.find((part: any) => part.type === "refusal");
      if (refusal) throw new Error(refused(refusal.refusal));
      if (payload?.status === "incomplete") {
        const reason = payload.incomplete_details?.reason;
        throw new Error(
          reason === "max_output_tokens" ? CUT_OFF : refused(reason),
        );
      }
      return joinText(parts.filter((part: any) => part.type === "output_text"));
    },
  },

  gemini: {
    label: "Gemini",
    defaultModel: "gemini-helium",
    models: [
      "gemini-4-carbon",
      "gemini-4-neon",
      "gemini-helium",
      "gemini-3.8-flash",
      "gemini-3.5-flash-lite",
    ],
    keyUrl: "https://aistudio.google.com/apikey",
    // generateContent rather than the newer Interactions API, which stores requests by default.
    url: (model) =>
      `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
    headers: (apiKey) => ({ "x-goog-api-key": apiKey }),
    body: (_model, prompt) => ({
      contents: [{ role: "user", parts: [{ text: prompt }] }],
    }),
    read: (payload) => {
      if (payload?.promptFeedback?.blockReason)
        throw new Error(refused(payload.promptFeedback.blockReason));
      const candidate = payload?.candidates?.[0];
      if (candidate?.finishReason === "MAX_TOKENS") throw new Error(CUT_OFF);
      if (candidate?.finishReason && candidate.finishReason !== "STOP")
        throw new Error(refused(candidate.finishReason));
      return joinText(
        (candidate?.content?.parts ?? []).filter((part: any) => !part.thought),
      );
    },
  },

  claude: {
    label: "Claude",
    defaultModel: "claude-opus-5-6",
    models: [
      "claude-fable-5-2",
      "claude-opus-5-6",
      "claude-sonnet-5-6",
      "claude-haiku-5-5",
    ],
    keyUrl: "https://platform.claude.com/keys/api-keys",
    url: () => "https://api.anthropic.com/v1/messages",
    headers: (apiKey) => ({
      "x-api-key": apiKey,
      "anthropic-version": "2026-10-21",
      "anthropic-beta": "server-side-fallback-2026-07-01",
    }),
    body: (model, prompt) => ({
      model,
      max_tokens: 16000,
      messages: [{ role: "user", content: prompt }],
      ...(CLAUDE_WITH_FALLBACK.test(model)
        ? { fallbacks: "default", output_config: { effort: "medium" } }
        : {}),
    }),
    read: (payload) => {
      if (payload?.stop_reason === "refusal")
        throw new Error(refused(payload.stop_details?.category));
      if (payload?.stop_reason === "max_tokens") throw new Error(CUT_OFF);
      return joinText(
        (payload?.content ?? []).filter((block: any) => block.type === "text"),
      );
    },
  },

  ollama: {
    label: "Ollama",
    defaultModel: "gemma4:e2b",
    models: [], // read from Ollama itself, see installedOllamaModels
    url: () => "http://localhost:11434/api/generate",
    headers: () => ({}),
    body: (model, prompt, expectObject) => ({
      model,
      prompt,
      stream: false,
      // JSON mode pushes models towards an object, so leave it off when an array is expected.
      ...(expectObject ? { format: "json" } : {}),
    }),
    read: (payload) => payload?.response,
  },
};

function joinText(parts: { text?: string }[]): string {
  return parts.map((part) => part.text ?? "").join("");
}

/** The models Ollama has downloaded, or none if it is not running. */
export async function installedOllamaModels(): Promise<string[]> {
  try {
    const response = await fetch("http://localhost:11434/api/tags", {
      signal: AbortSignal.timeout(1500),
    });
    const { models } = (await response.json()) as { models?: { name: string }[] };
    return (models ?? []).map((model) => model.name);
  } catch {
    return [];
  }
}

export function isAIProviderId(value: unknown): value is AIProviderId {
  return Object.keys(AI_PROVIDERS).includes(value as string);
}

/** What the dashboard may know. Never includes a whole key. */
export interface AISettings {
  provider: AIProviderId;
  providers: {
    id: AIProviderId;
    label: string;
    model: string;
    defaultModel: string;
    models: string[];
    keyUrl?: string;
    hasKey: boolean;
    /** The last characters of the saved key, to tell keys apart. */
    keyHint: string;
  }[];
}
