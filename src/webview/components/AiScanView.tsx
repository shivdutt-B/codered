import React, { useMemo, useState } from 'react';
import type { FileProcessingItem, WorkspaceFile } from '../../core/types';
import { Empty, plural, post, SeverityTally, titleCase } from './shared';

interface AiScanViewProps {
  files: WorkspaceFile[];
  run: FileProcessingItem[];
  isScanning: boolean;
  onStart: (scope: 'file' | 'openFiles' | 'workspace' | 'selected', files?: string[]) => void;
}

const expandSeverities = (counts: Record<string, number>) => Object.entries(counts).flatMap(([severity, count]) => Array<string>(count).fill(severity));

export default function AiScanView({ files, run, isScanning, onStart }: AiScanViewProps) {
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [query, setQuery] = useState('');

  // Files from the current run come first, and may include open files from outside the workspace.
  const rows = useMemo(() => {
    const inRun = new Set(run.map(file => file.path));
    const text = query.trim().toLowerCase();
    return [...run.map(file => ({ ...file, status: file })), ...files.filter(file => !inRun.has(file.path)).map(file => ({ ...file, status: undefined }))]
      .filter(file => !text || file.relativePath.toLowerCase().includes(text));
  }, [files, run, query]);
  const selectedPaths = files.filter(file => selected.has(file.path)).map(file => file.path);

  const toggle = (path: string) => {
    const next = new Set(selected);
    if (!next.delete(path)) next.add(path);
    setSelected(next);
  };

  return (
    <div className="page">
      <h2>AI scan</h2>
      <p className="muted lead">Sends whole files to your AI provider to look for flaws the rules miss. Results appear under Findings, marked AI.</p>
      <div className="toolbar">
        <button className="primary" disabled={isScanning || selectedPaths.length === 0} onClick={() => onStart('selected', selectedPaths)}>
          {selectedPaths.length === 0 ? 'Scan selected files' : `Scan ${plural(selectedPaths.length, 'selected file')}`}
        </button>
        <button disabled={isScanning} onClick={() => onStart('file')}>Scan active file</button>
        <button disabled={isScanning} onClick={() => onStart('openFiles')}>Scan open files</button>
        <button disabled={isScanning} onClick={() => onStart('workspace')}>Scan all {plural(files.length, 'file')}</button>
      </div>
      <div className="toolbar">
        <input type="search" aria-label="Filter files" placeholder="Filter files" value={query} onChange={e => setQuery(e.target.value)} />
        <button disabled={isScanning || rows.length === 0} onClick={() => setSelected(new Set([...selected, ...rows.map(row => row.path)]))}>Select shown</button>
        <button disabled={isScanning || selected.size === 0} onClick={() => setSelected(new Set())}>Clear selection</button>
        <button onClick={() => post('requestWorkspaceFiles')}>Reload list</button>
      </div>

      <div className="list">
        {rows.length === 0 && <Empty title={files.length === 0 ? 'No supported code files in this workspace' : 'No files match this filter'} />}
        {rows.map(({ path, relativePath, status }) => (
          <label key={path} className="row file-row">
            <input type="checkbox" checked={selected.has(path)} disabled={isScanning} onChange={() => toggle(path)} />
            <span className="path">{relativePath}</span>
            {status && <SeverityTally severities={expandSeverities(status.bySeverity)} />}
            {status && <span className={`status ${status.status}`}>{status.status === 'completed' && status.findings === 0 ? 'No findings' : titleCase(status.status)}</span>}
            {status?.error && <span className="error file-error">{status.error}</span>}
          </label>
        ))}
      </div>
    </div>
  );
}
