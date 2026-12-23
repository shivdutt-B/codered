import * as vscode from 'vscode';
import * as https from 'https';
import { DependencyVulnerability, ThreatSeverity } from '../core/types';

interface ParsedDependency {
  name: string;
  version: string;
  isDev: boolean;
}

interface OsvVulnerability {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: { type: string; score: string }[];
  affected?: { ranges?: { events: any[] }[] }[];
}

export class DependencyScanner {
  private cache: Map<string, { timestamp: number; data: DependencyVulnerability[] }> = new Map();
  private readonly CACHE_TTL = 30 * 60 * 1000;

  constructor() {}

  async scanWorkspace(): Promise<DependencyVulnerability[]> {
    return vscode.window.withProgress({
      location: vscode.ProgressLocation.Notification,
      title: "ThreatLens: Scanning workspace dependencies",
      cancellable: true
    }, async (progress, token) => {
      const allVulnerabilities: DependencyVulnerability[] = [];
      const manifestFiles = await this.findManifestFiles();

      if (manifestFiles.length === 0) {
        return [];
      }

      for (let i = 0; i < manifestFiles.length; i++) {
        if (token.isCancellationRequested) break;
        const uri = manifestFiles[i];
        
        try {
          const content = (await vscode.workspace.fs.readFile(uri)).toString();
          let dependencies: ParsedDependency[] = [];
          let ecosystem = '';

          const fileName = uri.path.split('/').pop();
          if (fileName === 'package.json') {
            dependencies = this.parsePackageJson(content);
            ecosystem = 'npm';
          } else if (fileName === 'requirements.txt') {
            dependencies = this.parseRequirementsTxt(content);
            ecosystem = 'PyPI';
          } else if (fileName === 'pom.xml') {
            dependencies = this.parsePomXml(content);
            ecosystem = 'Maven';
          } else if (fileName === 'Gemfile' || fileName === 'Gemfile.lock') {
            dependencies = this.parseGemfile(content);
            ecosystem = 'RubyGems';
          }

          progress.report({ message: `Scanning ${dependencies.length} dependencies in ${fileName}`, increment: (1 / manifestFiles.length) * 100 });

          for (const dep of dependencies) {
            if (token.isCancellationRequested) break;
            const vulns = await this.queryOSV(dep.name, dep.version, ecosystem);
            vulns.forEach(v => {
              v.fileUri = uri.toString();
              v.dependencyName = dep.name;
              v.packageName = dep.name;
              v.currentVersion = dep.version;
            });
            allVulnerabilities.push(...vulns);
          }
        } catch (error) {
          console.error(`Error scanning manifest ${uri.toString()}`, error);
        }
      }

      return allVulnerabilities;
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

  private parsePackageJson(content: string): ParsedDependency[] {
    const deps: ParsedDependency[] = [];
    try {
      const parsed = JSON.parse(content);
      const processDeps = (obj: any, isDev: boolean) => {
        if (!obj) return;
        for (const [name, version] of Object.entries(obj)) {
          const cleanVersion = (version as string).replace(/^[~^>=<]+/, '');
          deps.push({ name, version: cleanVersion, isDev });
        }
      };
      processDeps(parsed.dependencies, false);
      processDeps(parsed.devDependencies, true);
    } catch (e) {
    }
    return deps;
  }

  private parseRequirementsTxt(content: string): ParsedDependency[] {
    const deps: ParsedDependency[] = [];
    const lines = content.split('\n');
    for (const line of lines) {
      const match = line.match(/^([a-zA-Z0-9\-_]+)(?:==(.+))?/);
      if (match) {
        deps.push({ name: match[1], version: match[2] || 'unknown', isDev: false });
      }
    }
    return deps;
  }

  private parsePomXml(content: string): ParsedDependency[] {
    const deps: ParsedDependency[] = [];
    const regex = /<dependency>\s*<groupId>([^<]+)<\/groupId>\s*<artifactId>([^<]+)<\/artifactId>\s*<version>([^<]+)<\/version>/gm;
    let match;
    while ((match = regex.exec(content)) !== null) {
      deps.push({ name: `${match[1]}:${match[2]}`, version: match[3], isDev: false });
    }
    return deps;
  }

  private parseGemfile(content: string): ParsedDependency[] {
    const deps: ParsedDependency[] = [];
    const lines = content.split('\n');
    for (const line of lines) {
      const match = line.match(/^gem\s+['"]([^'"]+)['"](?:,\s*['"]([^'"]+)['"])?/);
      if (match) {
        deps.push({ name: match[1], version: match[2] || 'unknown', isDev: false });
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

    if (version === 'unknown') return [];

    const requestBody = JSON.stringify({
      version,
      package: {
        name: packageName,
        ecosystem
      }
    });

    try {
      const response = await this.makeHttpsPostRequest('api.osv.dev', '/v1/query', requestBody);
      const data = JSON.parse(response);
      
      const results: DependencyVulnerability[] = [];
      if (data.vulns && Array.isArray(data.vulns)) {
        for (const vuln of data.vulns as OsvVulnerability[]) {
          let score = 5.0;
          let severity = this.mapSeverity(score);
          if (vuln.aliases && vuln.aliases.some(a => a.includes('GHSA') || a.includes('CVE'))) {
            severity = ThreatSeverity.High;
          }

          let fixVersion: string | undefined = undefined;
          if (vuln.affected && vuln.affected[0] && vuln.affected[0].ranges && vuln.affected[0].ranges[0]) {
             const events = vuln.affected[0].ranges[0].events;
             const fixedEvent = events.find((e: any) => e.fixed);
             if (fixedEvent) {
                 fixVersion = fixedEvent.fixed;
             }
          }

          const cve = vuln.aliases ? vuln.aliases.find((a: string) => a.startsWith('CVE-')) : undefined;

          results.push({
            id: vuln.id,
            description: vuln.summary || 'No summary available',
            severity,
            dependencyName: packageName,
            packageName: packageName,
            currentVersion: version,
            fixedVersion: fixVersion,
            cveId: cve,
            cve: cve,
            fileUri: ''
          });
        }
      }

      this.cache.set(cacheKey, { timestamp: Date.now(), data: results });
      return results;

    } catch (e) {
      return [];
    }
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

  private mapSeverity(cvssScore: number): ThreatSeverity {
    if (cvssScore >= 9.0) return ThreatSeverity.Critical;
    if (cvssScore >= 7.0) return ThreatSeverity.High;
    if (cvssScore >= 4.0) return ThreatSeverity.Medium;
    return ThreatSeverity.Low;
  }
}
