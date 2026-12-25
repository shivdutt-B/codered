import React from 'react';
import type { DependencyVulnerability } from '../../core/types';
import { baseName, Empty, groupBy, plural, post, SeverityMark, severityRank, SeverityTally } from './shared';

export default function DependenciesView({ dependencies }: { dependencies: DependencyVulnerability[] }) {
  const packages = groupBy(dependencies, d => `${d.packageName || d.dependencyName} ${d.currentVersion} ${d.fileUri}`)
    .map(([key, group]): [string, DependencyVulnerability[]] => [key, group.sort((a, b) => severityRank(a.severity) - severityRank(b.severity))])
    .sort((a, b) => severityRank(a[1][0].severity) - severityRank(b[1][0].severity) || b[1].length - a[1].length);

  return (
    <div className="page">
      <div className="page-head">
        <h2>Dependencies</h2>
        <button className="primary" onClick={() => post('scanDependencies')}>Scan dependencies</button>
      </div>
      <p className="muted lead">
        {packages.length > 0
          ? `${plural(dependencies.length, 'known vulnerability', 'known vulnerabilities')} in ${plural(packages.length, 'package')}, according to OSV.dev.`
          : 'Checks package.json, requirements.txt, pom.xml and Gemfile against OSV.dev.'}
      </p>
      {packages.length === 0 && <Empty title="No vulnerable dependencies to show"><p>Run a scan to check the versions this workspace uses.</p></Empty>}
      {packages.map(([key, group]) => (
        <details key={key} className="group" open={packages.length <= 3}>
          <summary>
            <strong>{group[0].packageName || group[0].dependencyName}</strong>
            <span className="muted path">{group[0].currentVersion} in {baseName(decodeURIComponent(group[0].fileUri || ''))}</span>
            <SeverityTally severities={group.map(d => d.severity)} />
          </summary>
          {group.map(d => (
            <div key={d.id} className="row advisory-row">
              <SeverityMark severity={d.severity} />
              <a href={`https://osv.dev/vulnerability/${encodeURIComponent(d.id)}`}>{d.cveId || d.id}</a>
              <span>{d.description}</span>
              <span className="muted">{d.fixedVersion ? `Fixed in ${d.fixedVersion}` : 'No fix listed'}</span>
            </div>
          ))}
        </details>
      ))}
    </div>
  );
}
