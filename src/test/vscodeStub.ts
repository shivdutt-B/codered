import Module = require('node:module');
import * as path from 'node:path';

/** Minimal stand-in for the `vscode` module, which only exists inside the editor. Import this file first. */
class Uri {
  constructor(readonly fsPath: string) {}
  scheme = 'file';
  static file(fsPath: string) { return new Uri(fsPath); }
  static joinPath(base: Uri, ...parts: string[]) { return new Uri(path.posix.join(base.fsPath, ...parts)); }
  toString() { return `file://${this.fsPath}`; }
}

class EventEmitter {
  private listeners: ((value: unknown) => void)[] = [];
  event = (listener: (value: unknown) => void) => { this.listeners.push(listener); return { dispose() { /* unused */ } }; };
  fire(value?: unknown) { this.listeners.forEach(listener => listener(value)); }
}

class Range {
  start: { line: number; character: number };
  end: { line: number; character: number };
  constructor(startLine: number, startCharacter: number, endLine: number, endCharacter: number) {
    this.start = { line: startLine, character: startCharacter };
    this.end = { line: endLine, character: endCharacter };
  }
}

export const WORKSPACE = '/home/me/build/project';
export const files = new Map<string, string>();
export const settings: Record<string, unknown> = {};

/** Lets tests answer dialogs and inspect what was shown and edited. */
export const ui = {
  answer: undefined as string | undefined,
  detail: '',
  edits: [] as string[],
  document: undefined as unknown
};

const inWorkspace = (file: string) => file.startsWith(`${WORKSPACE}/`);
const stub = {
  Uri, EventEmitter, Range,
  CodeActionKind: { QuickFix: 'quickfix' },
  ProgressLocation: { Notification: 15 },
  WorkspaceEdit: class { text = ''; replace(_uri: Uri, _range: Range, text: string) { this.text = text; } },
  window: {
    withProgress: (_options: unknown, task: () => unknown) => task(),
    showInformationMessage: async (_message: string, options: { detail: string }) => {
      ui.detail = options.detail;
      return ui.answer;
    }
  },
  workspace: {
    openTextDocument: async () => ui.document,
    applyEdit: async (edit: { text: string }) => { ui.edits.push(edit.text); return true; },
    getConfiguration: () => ({ get: (key: string, fallback?: unknown) => settings[key] ?? fallback }),
    getWorkspaceFolder: (uri: Uri) => inWorkspace(uri.fsPath) ? { uri: new Uri(WORKSPACE) } : undefined,
    asRelativePath: (file: string) => inWorkspace(file) ? file.slice(WORKSPACE.length + 1) : file,
    fs: {
      readFile: async (uri: Uri) => {
        const content = files.get(uri.fsPath);
        if (content === undefined) throw new Error('FileNotFound');
        return Buffer.from(content);
      }
    }
  }
};

const loader = Module as unknown as { _load: (request: string, ...rest: unknown[]) => unknown };
const originalLoad = loader._load;
loader._load = (request, ...rest) => request === 'vscode' ? stub : originalLoad(request, ...rest);
