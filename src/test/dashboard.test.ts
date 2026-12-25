import { WORKSPACE, settings, ui } from './vscodeStub';
import * as assert from 'node:assert/strict';
import * as http from 'node:http';
import { AddressInfo } from 'node:net';
import { test } from 'node:test';
import * as vscode from 'vscode';
import { ScanOrchestrator } from '../core/scanOrchestrator';
import { ThreatCategory, ThreatFinding, ThreatSeverity } from '../core/types';
import { DashboardPanel } from '../dashboard/dashboardPanel';
import { AIEngine } from '../engines/aiEngine';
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
  Object.assign(AIEngine, { DEEPSEEK_URL: url, OLLAMA_URL: url });

  const source = 'const password = "Sup3rS3cret!";';
  await assert.rejects(AIEngine.performDeepScan(source, 'a.js'), /Set AI API Key/);

  const store = new Map<string, string>();
  AIEngine.useSecretStorage({
    get: async (key: string) => store.get(key),
    store: async (key: string, value: string) => { store.set(key, value); }
  } as unknown as vscode.SecretStorage);
  await AIEngine.setApiKey('k');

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
