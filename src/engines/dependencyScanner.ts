import * as vscode from 'vscode';
import * as https from 'https';
import * as semver from 'semver';
import { DependencyVulnerability, ThreatSeverity } from '../core/types';
import { cvss3BaseScore } from '../utils/cvss';

interface ParsedDependency {
  name: string;
  /** Undefined when the manifest does not pin down a version we can look up. */
  version?: string;
}

export interface DependencyScanResult {
  vulnerabilities: DependencyVulnerability[];
  /** Lookups or manifests that errored, so the result is incomplete. */
  failed: number;
  /** Dependencies skipped because no concrete version could be determined. */
  unresolved: number;
}

interface OsvVulnerability {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: { type: string; score: string }[];
  database_specific?: { severity?: string };
  affected?: { ranges?: { events: any[] }[] }[];
}

export class DependencyScanner {
  private cache: Map<string, { timestamp: number; data: DependencyVulnerability[] }> = new Map();
  private readonly CACHE_TTL = 30 * 60 * 1000;

  async scanWorkspace(): Promise<DependencyScanResult> {
    return vscode.window.withProgress({
      location: vscode.ProgressLocation.Notification,
      title: "Codered: Scanning workspace dependencies",
      cancellable: true
    }, async (progress, token) => {
      const result: DependencyScanResult = { vulnerabilities: [], failed: 0, unresolved: 0 };
      const manifestFiles = await this.findManifestFiles();

      for (let i = 0; i < manifestFiles.length; i++) {
        if (token.isCancellationRequested) break;
        const uri = manifestFiles[i];
        
        try {
          const content = Buffer.from(await vscode.workspace.fs.readFile(uri)).toString('utf8');
          let dependencies: ParsedDependency[] = [];
          let ecosystem = '';

          const fileName = uri.path.split('/').pop();
          if (fileName === 'package.json') {
            dependencies = await this.resolveInstalledVersions(uri, this.parsePackageJson(content));
            ecosystem = 'npm';
          } else if (fileName === 'requirements.txt') {
            dependencies = this.parseRequirementsTxt(content);
            ecosystem = 'PyPI';
          } else if (fileName === 'pom.xml') {
            dependencies = this.parsePomXml(content);
            ecosystem = 'Maven';
          } else if (fileName === 'Gemfile') {
            dependencies = this.parseGemfile(content);
            ecosystem = 'RubyGems';
          }

          progress.report({ message: `Scanning ${dependencies.length} dependencies in ${fileName}`, increment: (1 / manifestFiles.length) * 100 });

          for (const dep of dependencies) {
            if (token.isCancellationRequested) break;
            if (!dep.version) {
              result.unresolved++;
              continue;
            }
            try {
              const vulns = await this.queryOSV(dep.name, dep.version, ecosystem);
              // Copies, because the cached entries are shared between manifests.
              result.vulnerabilities.push(...vulns.map(v => ({ ...v, fileUri: uri.toString() })));
            } catch (error) {
              result.failed++;
              console.error(`Codered: OSV lookup failed for ${dep.name}@${dep.version}`, error);
            }
          }
        } catch (error) {
          result.failed++;
          console.error(`Error scanning manifest ${uri.toString()}`, error);
        }
      }

      return result;
    });
  }

  private async findManifestFiles(): Promise<vscode.Uri[]> {
    const patterns = [
      '**/package.json',
      '**/requirements.txt',
      '**/pom.xml',
      '**/Gemfile'
    ];
    
    const uris: vscode.Uri[] = [];
    for (const pattern of patterns) {
      const files = await vscode.workspace.findFiles(pattern, '**/node_modules/**');
      uris.push(...files);
    }
    return uris;
  }

  parsePackageJson(content: string): ParsedDependency[] {
    const parsed = JSON.parse(content);
    return Object.entries({ ...parsed.devDependencies, ...parsed.dependencies })
      .map(([name, range]) => ({ name, version: lowestVersion(String(range)) }));
  }

  /** Prefers what is really installed (package-lock.json, then node_modules) over the lowest version the range allows. */
  private async resolveInstalledVersions(manifest: vscode.Uri, dependencies: ParsedDependency[]): Promise<ParsedDependency[]> {
    const readJson = async (...path: string[]): Promise<any> => {
      try {
        const data = await vscode.workspace.fs.readFile(vscode.Uri.joinPath(manifest, '..', ...path));
        return JSON.parse(Buffer.from(data).toString('utf8'));
      } catch {
        return undefined;
      }
    };
    const lock = await readJson('package-lock.json');
    return Promise.all(dependencies.map(async ({ name, version }) => ({
      name,
      version: lockedVersion(lock, name)
        ?? (await readJson('node_modules', ...name.split('/'), 'package.json'))?.version
        ?? version
    })));
  }

  parseRequirementsTxt(content: string): ParsedDependency[] {
    const deps: ParsedDependency[] = [];
    for (const line of content.split(/\r?\n/)) {
      const match = line.trim().match(/^([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(?:(===?|~=|>=)\s*([^\s,;#]+))?(?!.*:\/\/)/);
      if (match) {
        deps.push({ name: match[1], version: match[3]?.replace(/\.\*$/, '') });
      }
    }
    return deps;
  }

  parsePomXml(content: string): ParsedDependency[] {
    const xml = content.replace(/<!--[\s\S]*?-->/g, '');
    const tag = (block: string, name: string) => block.match(new RegExp(`<${name}>\\s*([^<]+?)\\s*</${name}>`))?.[1];

    const properties = new Map<string, string>();
    const propertyBlock = xml.match(/<properties>([\s\S]*?)<\/properties>/)?.[1] || '';
    for (const [, name, value] of propertyBlock.matchAll(/<([\w.-]+)>\s*([^<]+?)\s*<\/\1>/g)) {
      properties.set(name, value);
    }

    const deps: ParsedDependency[] = [];
    for (const [, block] of xml.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
      const groupId = tag(block, 'groupId');
      const artifactId = tag(block, 'artifactId');
      if (!groupId || !artifactId) continue;
      const version = tag(block, 'version')?.replace(/\$\{([^}]+)\}/g, (reference, name) => properties.get(name) ?? reference);
      deps.push({ name: `${groupId}:${artifactId}`, version: version && !/[${[(]/.test(version) ? version : undefined });
    }
    return deps;
  }

  parseGemfile(content: string): ParsedDependency[] {
    const deps: ParsedDependency[] = [];
    for (const line of content.split(/\r?\n/)) {
      const match = line.match(/^\s*gem\s+['"]([^'"]+)['"](?:,\s*['"](?:~>|>=|=)?\s*(\d[^'"\s]*)['"])?/);
      if (match) {
        deps.push({ name: match[1], version: match[2] });
      }
    }
    return deps;
  }

  private async queryOSV(packageName: string, version: string, ecosystem: string): Promise<DependencyVulnerability[]> {
    const cacheKey = `${ecosystem}:${packageName}:${version}`;
    const cached = this.cache.get(cacheKey);
    if (cached && Date.now() - cached.timestamp < this.CACHE_TTL) {
      return cached.data;
    }

    const requestBody = JSON.stringify({
      version,
      package: {
        name: packageName,
        ecosystem
      }
    });

    const data = JSON.parse(await this.makeHttpsPostRequest('api.osv.dev', '/v1/query', requestBody));
    const results = ((data.vulns || []) as OsvVulnerability[]).map((vuln): DependencyVulnerability => {
      const fixedEvent = vuln.affected?.[0]?.ranges?.[0]?.events.find((e: any) => e.fixed);
      const cve = vuln.aliases?.find(alias => alias.startsWith('CVE-'));
      return {
        id: vuln.id,
        description: vuln.summary || vuln.details?.split('\n')[0] || 'No summary available',
        severity: osvSeverity(vuln),
        dependencyName: packageName,
        packageName,
        currentVersion: version,
        fixedVersion: fixedEvent?.fixed,
        cveId: cve,
        cve
      };
    });

    this.cache.set(cacheKey, { timestamp: Date.now(), data: results });
    return results;
  }

  private makeHttpsPostRequest(hostname: string, path: string, data: string): Promise<string> {
    return new Promise((resolve, reject) => {
      const req = https.request({
        hostname,
        path,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(data)
        },
        timeout: 5000
      }, (res) => {
        let responseData = '';
        res.on('data', chunk => responseData += chunk);
        res.on('end', () => {
          if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) {
            resolve(responseData);
          } else {
            reject(new Error(`Status Code: ${res.statusCode}`));
          }
        });
      });

      req.on('error', reject);
      req.on('timeout', () => {
        req.destroy();
        reject(new Error('Timeout'));
      });
      req.write(data);
      req.end();
    });
  }
}

function lowestVersion(range: string): string | undefined {
  try {
    const version = semver.minVersion(range)?.version;
    return version === '0.0.0' ? undefined : version; // "*" and friends say nothing about the version
  } catch {
    return undefined; // "latest", "workspace:*", git URLs
  }
}

function lockedVersion(lock: any, name: string): string | undefined {
  return lock?.packages?.[`node_modules/${name}`]?.version ?? lock?.dependencies?.[name]?.version;
}

export function osvSeverity(vuln: Pick<OsvVulnerability, 'severity' | 'database_specific'>): ThreatSeverity {
  switch (vuln.database_specific?.severity?.toUpperCase()) {
    case 'CRITICAL': return ThreatSeverity.Critical;
    case 'HIGH': return ThreatSeverity.High;
    case 'MODERATE':
    case 'MEDIUM': return ThreatSeverity.Medium;
    case 'LOW': return ThreatSeverity.Low;
  }

  const vector = vuln.severity?.find(entry => entry.type === 'CVSS_V3')?.score;
  const score = vector ? cvss3BaseScore(vector) : undefined;
  // ponytail: CVSS v4-only or unscored advisories fall back to Medium. Add a v4 calculator if those turn up often.
  if (score === undefined) return ThreatSeverity.Medium;
  if (score >= 9) return ThreatSeverity.Critical;
  if (score >= 7) return ThreatSeverity.High;
  if (score >= 4) return ThreatSeverity.Medium;
  return ThreatSeverity.Low;
}
