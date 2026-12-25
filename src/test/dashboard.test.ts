import { WORKSPACE, settings, ui } from './vscodeStub';
import * as assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as http from 'node:http';
import { AddressInfo } from 'node:net';
import { test } from 'node:test';
import * as vscode from 'vscode';
import { ScanOrchestrator } from '../core/scanOrchestrator';
import { ThreatCategory, ThreatFinding, ThreatSeverity } from '../core/types';
import { DashboardPanel } from '../dashboard/dashboardPanel';
import { AIEngine } from '../engines/aiEngine';
import { AI_PROVIDERS, AIProviderId } from '../engines/aiProviders';
import { applyAIFix } from '../engines/remediationEngine';
import { SecretDetectionEngine } from '../engines/secretDetection';
import { VulnerabilityEngine } from '../engines/vulnerabilityDetection';
import { RuleDatabase } from '../rules/ruleDatabase';
import { securityGrade } from '../utils/grade';
import { buildHtmlReport } from '../utils/report';

const finding = (file: string, line: number, extra: Partial<ThreatFinding> = {}): ThreatFinding => ({
  id: `${file}:${line}`, rule: 'r', message: 'm', severity: ThreatSeverity.High, category: ThreatCategory.Vulnerability,
  file, line, startCol: 0, endCol: 1, ...extra
});
const document = (file: string, text: string) => ({
  uri: vscode.Uri.file(file), fileName: file, languageId: 'javascript', getText: () => text
}) as unknown as vscode.TextDocument;

test('finding IDs are unique across files and stable between scans', () => {
  const orchestrator = new ScanOrchestrator(new SecretDetectionEngine(), new VulnerabilityEngine(new RuleDatabase()));
  const id = (file: string) => orchestrator.scanDocument(document(`${WORKSPACE}/${file}`, 'eval(x)'))[0].id;
  assert.notEqual(id('a.js'), id('b.js'));
  assert.equal(id('a.js'), id('a.js'));
});

test('a rescan replaces only static findings of the files it scanned', () => {
  DashboardPanel.replaceStaticFindings(['/a', '/b'], [finding('/a', 1), finding('/b', 1), finding('/a', 5, { id: 'ai', isAI: true })]);
  DashboardPanel.replaceStaticFindings(['/a'], []);
  assert.deepEqual(DashboardPanel.getFindings().map(f => f.id), ['/b:1', 'ai']);

  const change = (startLine: number, endLine: number, endCharacter: number, text: string) =>
    [{ range: new vscode.Range(startLine, 0, endLine, endCharacter), text }] as unknown as vscode.TextDocumentContentChangeEvent[];
  const aiLine = () => DashboardPanel.getFindings().find(f => f.isAI)!.line;
  DashboardPanel.shiftAIFindings('/a', change(2, 2, 0, 'x\ny\n'));
  assert.equal(aiLine(), 7);
  DashboardPanel.shiftAIFindings('/a', change(6, 7, 0, ''));
  assert.equal(aiLine(), 6);
  DashboardPanel.shiftAIFindings('/a', change(8, 8, 0, '\n'));
  assert.equal(aiLine(), 6);

  DashboardPanel.removeFinding('ai');
  assert.deepEqual(DashboardPanel.getFindings().map(f => f.id), ['/b:1']);
});

test('the report escapes findings', () => {
  const html = buildHtmlReport([finding('/<img src=x>', 0, { message: '<script>alert(1)</script>' })], 'now');
  assert.ok(!html.includes('<script>') && !html.includes('<img'));
  assert.ok(html.includes('&lt;script&gt;') && !html.includes('xxx'));
});

test('the grade follows the worst severity', () => {
  assert.equal(securityGrade({ critical: 1 }, 1).grade, 'F');
  assert.equal(securityGrade({ low: 50 }, 1).grade, 'B');
  assert.equal(securityGrade({}, 1).grade, 'A');
  assert.equal(securityGrade({}, 0).grade, '–');
});

test('AI requests: masking, response shapes and cancellation', async t => {
  let reply = '';
  let body = '';
  const server = http.createServer((req, res) => {
    body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      if (reply === 'hang') return;
      res.end(JSON.stringify({ response: reply, choices: [{ message: { content: reply } }] }));
    });
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  const realUrls = Object.values(AI_PROVIDERS).map(provider => provider.url);
  Object.values(AI_PROVIDERS).forEach(provider => { provider.url = () => url; });
  t.after(() => Object.values(AI_PROVIDERS).forEach((provider, i) => { provider.url = realUrls[i]; }));

  const source = 'const password = "Sup3rS3cret!";';
  await assert.rejects(AIEngine.performDeepScan(source, 'a.js'), /Set AI API Key/);

  const store = new Map<string, string>();
  AIEngine.useSecretStorage({
    get: async (key: string) => store.get(key),
    store: async (key: string, value: string) => { store.set(key, value); }
  } as unknown as vscode.SecretStorage);
  await AIEngine.setApiKey('deepseek', ' k ');
  assert.equal(store.get('codered.apiKey'), 'k');

  const item = { rule: 'X', message: 'm', severity: 'critical', line: 0, startCol: 0, endCol: 3 };
  for (const shape of [[item], { findings: [item] }, item]) {
    reply = JSON.stringify(shape);
    const [result] = await AIEngine.performDeepScan(source, 'a.js');
    assert.equal(result.severity, 'Critical');
  }
  assert.ok(!body.includes('Sup3rS3cret!') && body.includes('deepseek-flash'));

  reply = JSON.stringify({ explanation: 'e', replacement: 'const password = "[REDACTED_SECRET]";' });
  await assert.rejects(AIEngine.analyzeVulnerability('r', 'm', source, 'a.js', 0), /masked secret/);

  settings.aiProvider = 'ollama';
  t.after(() => { delete settings.aiProvider; });
  reply = '[]';
  assert.deepEqual(await AIEngine.performDeepScan(source, 'a.js'), []);
  assert.ok(body.includes('Sup3rS3cret!') && !body.includes('"format"'));

  let saved = 0;
  ui.document = {
    fileName: 'a.js', lineCount: 1, version: 1, getText: () => '  eval(z);',
    lineAt: () => ({ text: '  eval(z);', range: new vscode.Range(0, 0, 0, 10) }), save: async () => { saved++; }
  };
  reply = JSON.stringify({ explanation: 'why', replacement: 'JSON.parse(z);' });
  assert.equal(await applyAIFix(vscode.Uri.file('/a.js'), finding('/a.js', 0)), false);
  assert.deepEqual([ui.edits, saved], [[], 0]);
  assert.match(ui.detail, /why[\s\S]*eval\(z\)[\s\S]*JSON\.parse\(z\)/);
  ui.answer = 'Apply Fix';
  assert.equal(await applyAIFix(vscode.Uri.file('/a.js'), finding('/a.js', 0)), true);
  assert.deepEqual([ui.edits, saved], [['  JSON.parse(z);'], 1]);

  reply = 'hang';
  const abort = new AbortController();
  setTimeout(() => abort.abort(), 50);
  await assert.rejects(AIEngine.performDeepScan(source, 'a.js', abort.signal), /abort/i);
});

test('each provider gets its own request format, key and model', async t => {
  // What each API returns for a normal reply, a cut-off reply and a refusal.
  const cases: Record<Exclude<AIProviderId, 'ollama'>, { auth: [string, string]; ok: object; cutOff: object; refusal: object; check: (body: any) => void }> = {
    deepseek: {
      auth: ['authorization', 'Bearer key-deepseek'],
      ok: { choices: [{ finish_reason: 'stop', message: { content: '[]' } }] },
      cutOff: { choices: [{ finish_reason: 'length', message: { content: '[' } }] },
      refusal: { choices: [{ finish_reason: 'content_filter', message: { content: '' } }] },
      check: body => assert.equal(body.messages[0].role, 'user')
    },
    openai: {
      auth: ['authorization', 'Bearer key-openai'],
      ok: { status: 'completed', output: [{ type: 'reasoning' }, { type: 'message', content: [{ type: 'output_text', text: '[' }, { type: 'output_text', text: ']' }] }] },
      cutOff: { status: 'incomplete', incomplete_details: { reason: 'max_output_tokens' }, output: [] },
      refusal: { status: 'completed', output: [{ type: 'message', content: [{ type: 'refusal', refusal: 'no' }] }] },
      check: body => assert.equal(body.store, false)
    },
    gemini: {
      auth: ['x-goog-api-key', 'key-gemini'],
      ok: { candidates: [{ finishReason: 'STOP', content: { parts: [{ text: 'thinking', thought: true }, { text: '[]' }] } }] },
      cutOff: { candidates: [{ finishReason: 'MAX_TOKENS', content: { parts: [{ text: '[' }] } }] },
      refusal: { promptFeedback: { blockReason: 'SAFETY' } },
      check: body => assert.ok(body.contents[0].parts[0].text)
    },
    claude: {
      auth: ['x-api-key', 'key-claude'],
      ok: { stop_reason: 'end_turn', content: [{ type: 'thinking', thinking: '' }, { type: 'text', text: '[]' }] },
      cutOff: { stop_reason: 'max_tokens', content: [{ type: 'text', text: '[' }] },
      refusal: { stop_reason: 'refusal', stop_details: { category: 'cyber' }, content: [] },
      check: body => assert.deepEqual([body.max_tokens, body.fallbacks], [16000, 'default'])
    }
  };

  let status = 200;
  let reply: object = {};
  let request = { headers: {} as http.IncomingHttpHeaders, body: {} as any };
  const server = http.createServer((req, res) => {
    let data = '';
    req.on('data', chunk => data += chunk);
    req.on('end', () => {
      request = { headers: req.headers, body: JSON.parse(data) };
      res.writeHead(status).end(JSON.stringify(reply));
    });
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  const store = new Map<string, string>();
  AIEngine.useSecretStorage({
    get: async (key: string) => store.get(key),
    store: async (key: string, value: string) => { store.set(key, value); },
    delete: async (key: string) => { store.delete(key); }
  } as unknown as vscode.SecretStorage);
  t.after(() => { server.close(); delete settings.aiProvider; delete settings.aiModels; });

  for (const [id, { auth, ok, cutOff, refusal, check }] of Object.entries(cases) as [keyof typeof cases, typeof cases.openai][]) {
    const provider = AI_PROVIDERS[id];
    const realUrl = provider.url;
    assert.ok(realUrl(provider.defaultModel).startsWith('https://'));
    provider.url = () => url;
    settings.aiProvider = id;
    const scan = () => AIEngine.performDeepScan('const password = "Sup3rS3cret!";', 'a.js');

    await assert.rejects(scan(), new RegExp(`No ${provider.label} API key`));
    await AIEngine.setApiKey(id, `key-${id}`);

    reply = ok;
    assert.deepEqual(await scan(), [], id);
    assert.equal(request.headers[auth[0]], auth[1]);
    assert.ok(!JSON.stringify(request.body).includes('Sup3rS3cret!'), id);
    check(request.body);

    reply = cutOff;
    await assert.rejects(scan(), /cut off/, id);
    reply = refusal;
    await assert.rejects(scan(), /declined/, id);

    status = 401;
    reply = { error: { message: 'bad key' } };
    await assert.rejects(scan(), new RegExp(`${provider.label} API error: 401 bad key`));
    status = 200;
    provider.url = realUrl;
  }

  assert.match(AI_PROVIDERS.gemini.url('a/b?c'), /models\/a%2Fb%3Fc:generateContent$/);
  settings.aiModels = { claude: 'claude-haiku-5-5', openai: 'not-in-the-list' };
  const ai = await AIEngine.getSettings();
  assert.equal(ai.providers.find(p => p.id === 'claude')!.model, 'claude-haiku-5-5');
  assert.equal(ai.providers.find(p => p.id === 'openai')!.model, 'gpt-6.2-sol');
  assert.ok(!JSON.stringify(ai).includes('key-'), 'keys must never reach the dashboard');
  assert.ok(!('fallbacks' in (AI_PROVIDERS.claude.body('claude-haiku-5-5', 'x', false) as object)));

  await AIEngine.setApiKey('gemini', 'long-enough-gemini-key-1234');
  const manifest = JSON.parse(readFileSync('package.json', 'utf8'));
  const masked = await AIEngine.getSettings();
  assert.equal(masked.providers.find(p => p.id === 'gemini')!.keyHint, '1234');
  assert.ok(!JSON.stringify(masked).includes('gemini-key'));
  for (const { id, defaultModel, models } of Object.entries(AI_PROVIDERS).map(([id, p]) => ({ id, ...p }))) {
    if (id === 'ollama') continue;
    assert.ok(models.includes(defaultModel), id);
    assert.deepEqual(manifest.contributes.configuration.properties['codered.aiModels'].properties[id].enum, models, `${id} in package.json`);
  }

  await assert.rejects(AIEngine.setApiKey('openai', 'two words'), /does not look like/);
  await AIEngine.setApiKey('openai', '');
  assert.deepEqual((await AIEngine.getSettings()).providers.filter(p => p.hasKey).map(p => p.id), ['deepseek', 'gemini', 'claude']);
});
