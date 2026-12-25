import './vscodeStub';
import * as assert from 'node:assert/strict';
import { test } from 'node:test';
import { DependencyScanner, osvSeverity } from '../engines/dependencyScanner';
import { cvss3BaseScore } from '../utils/cvss';

const scanner = new DependencyScanner();
const versions = (deps: { name: string; version?: string }[]) => Object.fromEntries(deps.map(d => [d.name, d.version]));

test('requirements.txt', () => {
  assert.deepEqual(versions(scanner.parseRequirementsTxt(
    'flask>=2.0\ndjango==3.2.0 # pin\nrequests[security]==2.25.1\nzope.interface == 5.0\nsix\n# comment\n-r other.txt\ngit+https://x/y.git'
  )), { flask: '2.0', django: '3.2.0', requests: '2.25.1', 'zope.interface': '5.0', six: undefined });
});

test('package.json ranges', () => {
  assert.deepEqual(versions(scanner.parsePackageJson(JSON.stringify({
    dependencies: { a: '^1.2.0', b: '1.x || 2.x', c: 'workspace:*', d: 'latest', e: '*' }
  }))), { a: '1.2.0', b: '1.0.0', c: undefined, d: undefined, e: undefined });
});

test('pom.xml properties', () => {
  const dependency = (id: string, version: string) =>
    `<dependency><artifactId>${id}</artifactId><groupId>g</groupId>${version && `<version>${version}</version>`}</dependency>`;
  assert.deepEqual(versions(scanner.parsePomXml(
    `<properties><x.version>1.5</x.version></properties>${dependency('a', '${x.version}')}${dependency('b', '${missing}')}${dependency('c', '')}`
  )), { 'g:a': '1.5', 'g:b': undefined, 'g:c': undefined });
});

test('Gemfile', () => {
  assert.deepEqual(versions(scanner.parseGemfile("gem 'rails', '~> 5.0.1'\n  gem \"rack\"\n")), { rails: '5.0.1', rack: undefined });
});

test('CVSS v3 base scores match the published examples', () => {
  assert.equal(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.equal(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'), 10);
  assert.equal(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1);
  assert.equal(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'), 0);
  assert.equal(cvss3BaseScore('nonsense'), undefined);
});

test('OSV severity', () => {
  assert.equal(osvSeverity({ database_specific: { severity: 'MODERATE' } }), 'Medium');
  assert.equal(osvSeverity({ severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] }), 'Critical');
  assert.equal(osvSeverity({}), 'Medium');
});
