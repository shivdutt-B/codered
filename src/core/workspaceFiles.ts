import * as vscode from 'vscode';

export const CODE_FILE_GLOB = '**/*.{js,jsx,ts,tsx,py,java,html,json,go,cs,c,cpp,h,hpp,rb,php,rs,kt,swift,vue,css,scss,yaml,yml,xml,sql,sh,bash,bat,ps1,dart,ex,exs,scala,lua,pl}';

export const CODE_FILE_EXCLUDE_GLOB = '**/{node_modules,.git,.hg,.svn,.vscode,.idea,.github,.gitlab,dist,out,build,coverage,target,bin,obj,.next,.nuxt,.turbo,.nx,.cache,.parcel-cache,.vite,.pytest_cache,__pycache__,.mypy_cache,.gradle,.serverless,.terraform,metadata,.metadata,generated}/**';

const IGNORED_DIRECTORY_NAMES = new Set([
  'node_modules', '.git', '.hg', '.svn', '.vscode', '.idea', '.github', '.gitlab',
  'dist', 'out', 'build', 'coverage', 'target', 'bin', 'obj', '.next', '.nuxt',
  '.turbo', '.nx', '.cache', '.parcel-cache', '.vite', '.pytest_cache', '__pycache__',
  '.mypy_cache', '.gradle', '.serverless', '.terraform', 'metadata', '.metadata', 'generated'
]);

const IGNORED_FILE_NAMES = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml',
  'bun.lockb', 'gemfile.lock', 'poetry.lock', 'pipfile.lock'
]);

export function isIgnoredWorkspacePath(filePath: string): boolean {
  // Only folders inside the workspace count: a project may itself live under e.g. ~/build.
  const inWorkspace = vscode.workspace.getWorkspaceFolder(vscode.Uri.file(filePath)) !== undefined;
  const relativePath = inWorkspace ? vscode.workspace.asRelativePath(filePath, false) : filePath.replace(/^.*[\\/]/, '');
  const segments = relativePath.replace(/\\/g, '/').toLowerCase().split('/');
  const fileName = segments[segments.length - 1] || '';

  if (segments.some(segment => IGNORED_DIRECTORY_NAMES.has(segment))) return true;
  if (IGNORED_FILE_NAMES.has(fileName)) return true;
  if (/\.(map|log|tmp|cache|tsbuildinfo|lock|swp|swo)$/.test(fileName)) return true;
  if (/\.(min|bundle|generated|gen)\.[a-z0-9]+$/.test(fileName)) return true;

  return false;
}
