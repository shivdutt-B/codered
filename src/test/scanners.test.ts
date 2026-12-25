import { WORKSPACE, files } from './vscodeStub';
import * as assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import * as vscode from 'vscode';
import { isIgnoredWorkspacePath } from '../core/workspaceFiles';
import { REDACTED, SecretDetectionEngine } from '../engines/secretDetection';
import { VulnerabilityEngine } from '../engines/vulnerabilityDetection';
import { RuleDatabase } from '../rules/ruleDatabase';

const database = new RuleDatabase();
const engine = new VulnerabilityEngine(database);
const secrets = new SecretDetectionEngine();
const scan = (code: string, language = 'javascript') => engine.scanDocument(code, language);
const ruleIds = (code: string, language?: string) => scan(code, language).map(f => f.ruleId);
const secretRules = (code: string, language = 'javascript') => secrets.scanDocument(code, language).map(f => f.rule);
const sample = (file: string) => readFileSync(`sample-project/src/${file}`, 'utf8');

test('every planted issue in the sample project is found once', () => {
  const lines = (file: string, language: string) => scan(sample(file), language).map(f => f.line + 1);
  assert.deepEqual(lines('app.js', 'javascript'), [9, 13, 17, 21, 25, 30, 34, 38, 42, 47, 50, 51]);
  assert.deepEqual(lines('app.py', 'python'), [8, 12, 17, 22, 26, 30]);
  assert.deepEqual(lines('Main.java', 'java'), [10, 11, 15, 19, 23, 27]);
  assert.deepEqual(secrets.scanDocument(sample('config/secrets.js'), 'javascript').map(f => f.line + 1).sort((a, b) => a - b), [1, 2, 3, 4, 5, 6, 7, 8]);
});

test('quick fixes leave valid code behind', () => {
  const applyFix = (code: string) => {
    const [finding] = scan(code);
    return finding.fix?.replacement === undefined
      ? undefined
      : code.slice(0, finding.startCol) + finding.fix.replacement + code.slice(finding.endCol);
  };
  assert.equal(applyFix('el.innerHTML = value;'), 'el.textContent = value;');
  assert.equal(applyFix("createHash('md5').update(x)"), "createHash('sha256').update(x)");
  assert.equal(applyFix("const u = 'http://api.internal/v1';"), "const u = 'https://api.internal/v1';");
  assert.equal(applyFix('eval(x)'), undefined);
  assert.equal(applyFix('db.query("SELECT * FROM t WHERE id=" + id)'), undefined);
});

test('React files get the plain JS/TS rules', () => {
  assert.deepEqual(ruleIds('eval(x)', 'javascriptreact'), ['eval-js']);
  assert.deepEqual(ruleIds('eval(x)', 'typescriptreact'), ['eval-js']);
});

test('SQL injection covers more than SELECT', () => {
  assert.deepEqual(ruleIds('db.query("DELETE FROM t WHERE id=" + id)'), ['sql-inj-js']);
  assert.deepEqual(ruleIds('db.query("DELETE FROM t WHERE id=?", [id])'), []);
  assert.deepEqual(ruleIds('cur.execute("DELETE FROM t WHERE id=%s" % id)', 'python'), ['sql-inj-py']);
  assert.deepEqual(ruleIds('cur.execute("SELECT 1 WHERE id=%s", (id,))', 'python'), []);
});

test('command injection ignores RegExp.exec', () => {
  assert.deepEqual(ruleIds('/a/.exec(str + x)'), []);
  assert.deepEqual(ruleIds('exec("ls " + dir)'), ['cmd-inj-js']);
  assert.deepEqual(ruleIds('child_process.execSync(`ls ${dir}`)'), ['cmd-inj-js']);
});

test('comments are skipped without hiding code', () => {
  assert.deepEqual(ruleIds('/*\n eval(x)\n*/\neval(y)').length, 1);
  assert.deepEqual(ruleIds('/* note */ eval(x)'), ['eval-js']);
  assert.deepEqual(secretRules('#password = "Sup3rS3cret!";').length, 1);
  assert.deepEqual(secretRules('# password = "Sup3rS3cret!"', 'python'), []);
});

test('XML namespaces are not insecure URLs', () => {
  assert.deepEqual(ruleIds('<svg xmlns="http://www.w3.org/2000/svg">', 'html'), []);
  assert.deepEqual(ruleIds('<x xmlns:a="http://corp.internal/ns">', 'xml'), []);
});

test('secrets: placeholders are ignored, real values containing "test" are not', () => {
  assert.equal(secretRules('const password = "myTestPass99!"').length, 1);
  for (const value of ['your-api-key', 'changeme', '${DB_PASSWORD}', 'Enter your password']) {
    assert.deepEqual(secretRules(`const password = "${value}"`), [], value);
  }
});

test('secrets: JSON keys, unquoted config and URLs without a port', () => {
  assert.equal(secretRules('"password": "Sup3rS3cret!"', 'json').length, 1);
  assert.equal(secretRules('DB_PASSWORD=Sup3rS3cret99', 'shellscript').length, 1);
  assert.equal(secretRules('  password: Sup3rS3cret99', 'yaml').length, 1);
  assert.deepEqual(secretRules('password: ${DB_PASSWORD}', 'yaml'), []);
  assert.deepEqual(secretRules('password = getPassword(user)', 'python'), []);
  assert.deepEqual(secretRules('const u = "postgres://u:p4ss@db.internal/app"'), ['Connection String']);
  assert.deepEqual(secretRules('const cfg = { projectId: "my-app" }'), []);
});

test('redaction removes every secret and keeps line numbers', () => {
  const source = sample('config/secrets.js') + '\n// const password = "Commented0ut!"\n' +
    '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7mzG\n-----END RSA PRIVATE KEY-----\nconst sql = "SELECT * FROM users";';
  const redacted = secrets.redact(source, '');
  for (const finding of secrets.scanDocument(sample('config/secrets.js'), 'javascript')) {
    if (finding.rule !== 'Private Key') assert.ok(!redacted.includes(finding.match!), finding.rule);
  }
  for (const secret of ['Commented0ut!', 'MIIEpAIBAAKCAQEA7mzG']) assert.ok(!redacted.includes(secret), secret);
  assert.equal(redacted.split('\n').length, source.split('\n').length);
  assert.ok(redacted.includes('"SELECT * FROM users"'));
  assert.equal(secrets.redact('API_KEY=Sup3rS3cret99', 'properties'), `API_KEY=${REDACTED}`);
});

test('custom rules: defaults, bad entries, half-typed files and deletion', async () => {
  const folder = vscode.Uri.file(WORKSPACE);
  const file = `${WORKSPACE}/.codered.json`;
  files.set(file, JSON.stringify([{ name: 'No foo', pattern: 'foo' }, { name: 'Broken', pattern: '(' }, null]));
  await database.loadCustomWorkspaceRules(folder);
  assert.deepEqual(scan('foo').map(f => [f.rule, f.severity]), [['[Custom] No foo', 'Medium']]);

  files.set(file, '[{');
  await database.loadCustomWorkspaceRules(folder);
  assert.equal(scan('foo').length, 1);

  files.delete(file);
  await database.loadCustomWorkspaceRules(folder);
  assert.equal(scan('foo').length, 0);
});

test('only folders inside the workspace are ignored', () => {
  assert.equal(isIgnoredWorkspacePath(`${WORKSPACE}/src/a.js`), false); // WORKSPACE itself is under "build"
  assert.equal(isIgnoredWorkspacePath(`${WORKSPACE}/dist/a.js`), true);
  assert.equal(isIgnoredWorkspacePath(`${WORKSPACE}/src/a.min.js`), true);
});
