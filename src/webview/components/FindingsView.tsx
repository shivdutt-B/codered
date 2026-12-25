import React, { useMemo, useState } from 'react';
import type { ThreatFinding } from '../../core/types';
import { securityGrade } from '../../utils/grade';
import { baseName, Empty, groupBy, plural, post, SEVERITIES, SeverityMark, severityRank, SeverityTally, titleCase } from './shared';

interface FindingsViewProps {
  findings: ThreatFinding[];
  bySeverity: Record<string, number>;
  filesScanned: number;
  scanTimestamp: string;
  relativePaths: Map<string, string>;
  selectedId?: string;
  onSelect: (id: string) => void;
}

const SOURCES = { all: 'All', scanner: 'Scanner', ai: 'AI' };

export function codeExcerpt(finding: ThreatFinding): string {
  const code = (finding.snippet || finding.match || '').trim();
  // Keep secrets out of screenshots and screen shares.
  return finding.category === 'Secret' && code ? `${code.slice(0, 4)}…` : code;
}

export default function FindingsView({ findings, bySeverity, filesScanned, scanTimestamp, relativePaths, selectedId, onSelect }: FindingsViewProps) {
  const [severity, setSeverity] = useState<string | null>(null);
  const [source, setSource] = useState<keyof typeof SOURCES>('all');
  const [search, setSearch] = useState('');

  const files = useMemo(() => {
    const query = search.trim().toLowerCase();
    const visible = findings.filter(f =>
      (!severity || f.severity.toLowerCase() === severity) &&
      (source === 'all' || Boolean(f.isAI) === (source === 'ai')) &&
      (!query || `${f.rule} ${f.message} ${f.file} ${f.cweId}`.toLowerCase().includes(query))
    );
    const worst = (group: ThreatFinding[]) => Math.min(...group.map(f => severityRank(f.severity)));
    return groupBy(visible, f => f.file || '')
      .map(([file, group]): [string, ThreatFinding[]] => [file, group.sort((a, b) => a.line - b.line)])
      .sort((a, b) => worst(a[1]) - worst(b[1]) || b[1].length - a[1].length || a[0].localeCompare(b[0]));
  }, [findings, severity, source, search]);

  const health = securityGrade(bySeverity, filesScanned);
  const clearFilters = () => { setSeverity(null); setSource('all'); setSearch(''); };

  if (findings.length === 0) {
    return filesScanned === 0
      ? <Empty title="Nothing scanned yet"><p>Scan the workspace to look for secrets and vulnerable code.</p><button className="primary" onClick={() => post('refresh')}>Scan workspace</button></Empty>
      : <Empty title="No findings"><p>{plural(filesScanned, 'file')} scanned. An AI scan can look for logic flaws that the rules miss.</p></Empty>;
  }

  return (
    <div className="findings">
      <div className="summary">
        <span className="grade" style={{ color: health.color }} title={health.reason}>{health.grade}</span>
        <div className="summary-text">
          <strong>{plural(findings.length, 'finding')} in {plural(new Set(findings.map(f => f.file)).size, 'file')}</strong>
          <span className="muted">{plural(filesScanned, 'file')} scanned, updated {scanTimestamp}</span>
        </div>
        <button onClick={() => post('exportReport')}>Export report</button>
      </div>

      <div className="severity-bar" role="group" aria-label="Filter by severity">
        {SEVERITIES.filter(name => bySeverity[name]).map(name => (
          <button
            key={name}
            className={`segment ${name}`}
            style={{ flexGrow: bySeverity[name] }}
            aria-pressed={severity === name}
            onClick={() => setSeverity(severity === name ? null : name)}
          >
            <strong>{bySeverity[name]}</strong> {titleCase(name)}
          </button>
        ))}
      </div>

      <div className="toolbar">
        <input type="search" aria-label="Filter findings" placeholder="Filter by rule, file or CWE" value={search} onChange={e => setSearch(e.target.value)} />
        <div className="switch" role="group" aria-label="Found by">
          {(Object.keys(SOURCES) as (keyof typeof SOURCES)[]).map(key => <button key={key} aria-pressed={source === key} onClick={() => setSource(key)}>{SOURCES[key]}</button>)}
        </div>
      </div>

      {files.length === 0 && <Empty title="No findings match these filters"><button onClick={clearFilters}>Clear filters</button></Empty>}
      {files.map(([file, group]) => (
        <details key={file} className="group" open>
          <summary>
            <strong>{baseName(file)}</strong>
            <span className="muted path">{relativePaths.get(file) || file}</span>
            <SeverityTally severities={group.map(f => f.severity)} />
          </summary>
          {group.map(f => (
            <button key={f.id} className="row finding-row" aria-current={f.id === selectedId} onClick={() => onSelect(f.id!)}>
              <span className="gutter">{f.line + 1}</span>
              <SeverityMark severity={f.severity} />
              <span className="rule">{f.rule}{f.isAI && <span className="tag">AI</span>}</span>
              <code>{codeExcerpt(f)}</code>
            </button>
          ))}
        </details>
      ))}
    </div>
  );
}
