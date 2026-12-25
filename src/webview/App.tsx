import React, { useCallback, useEffect, useMemo, useState } from 'react';
import type { DependencyVulnerability, FileProcessingItem, ThreatFinding, WorkspaceFile } from '../core/types';
import type { AISettings } from '../engines/aiProviders';
import type { ThreatIntelItem } from '../engines/dynamicIntelEngine';
import AiSettingsForm, { type AIStatus } from './components/AiSettingsForm';
import AiScanView from './components/AiScanView';
import CustomRuleForm from './components/CustomRuleForm';
import DependenciesView from './components/DependenciesView';
import FindingInspector from './components/FindingInspector';
import FindingsView from './components/FindingsView';
import { plural, post } from './components/shared';
import ThreatIntelView from './components/ThreatIntelView';

interface DashboardData {
  findings: ThreatFinding[];
  dependencies: DependencyVulnerability[];
  bySeverity: Record<string, number>;
  scanTimestamp: string;
  filesScanned: number;
  threatIntel: ThreatIntelItem[];
}

interface DeepScanProgress {
  status: 'running' | 'completed' | 'failed' | 'cancelled';
  total?: number;
  completed?: number;
  errors?: number;
  message: string;
  files?: FileProcessingItem[];
}

const TABS = { findings: 'Findings', aiScan: 'AI scan', dependencies: 'Dependencies', threatIntel: 'Threat intel', settings: 'Settings' };
type Tab = keyof typeof TABS;

const emptyData: DashboardData = { findings: [], dependencies: [], bySeverity: {}, scanTimestamp: '', filesScanned: 0, threatIntel: [] };

export default function App() {
  const [data, setData] = useState(emptyData);
  const [tab, setTab] = useState<Tab>('findings');
  const [selectedId, setSelectedId] = useState<string>();
  const [workspaceFiles, setWorkspaceFiles] = useState<WorkspaceFile[]>([]);
  const [run, setRun] = useState<FileProcessingItem[]>([]);
  const [aiSettings, setAiSettings] = useState<AISettings>();
  const [aiStatus, setAiStatus] = useState<AIStatus>();
  const [progress, setProgress] = useState<DeepScanProgress | null>(null);

  useEffect(() => {
    const onMessage = ({ data: message }: MessageEvent) => {
      if (message.command === 'updateData') setData(message.data);
      else if (message.command === 'workspaceFiles') setWorkspaceFiles(message.files || []);
      else if (message.command === 'aiSettings') setAiSettings(message.settings);
      else if (message.command === 'aiStatus') setAiStatus(message);
      else if (message.command === 'deepScanProgress') {
        setProgress(message.progress);
        if (message.progress.files) setRun(message.progress.files);
      }
    };
    window.addEventListener('message', onMessage);
    post('ready');
    return () => window.removeEventListener('message', onMessage);
  }, []);

  const isScanning = progress?.status === 'running';
  const startAiScan = (scope: string, files?: string[]) => {
    setRun([]);
    setProgress({ status: 'running', message: 'Starting…' });
    post('runDeepScan', { scope, files });
  };

  const relativePaths = useMemo(() => new Map(workspaceFiles.map(file => [file.path, file.relativePath])), [workspaceFiles]);
  // Looked up by ID, so the details close by themselves once a finding is fixed.
  const selected = data.findings.find(finding => finding.id === selectedId);
  const closeInspector = useCallback(() => setSelectedId(undefined), []);
  const counts: Partial<Record<Tab, number>> = { findings: data.findings.length, dependencies: data.dependencies.length };

  return (
    <div className="app">
      <header className="top">
        <svg className="logo" viewBox="0 0 24 24" role="img" aria-label="Codered"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z" fill="#e53935" /><path d="m12 6.5-3.5 6H11v4l3.5-6H12z" fill="#fff" /></svg>
        <nav aria-label="Dashboard sections">
          {(Object.keys(TABS) as Tab[]).map(key => (
            <button key={key} className="tab" aria-current={tab === key ? 'page' : undefined} onClick={() => setTab(key)}>
              {TABS[key]}{counts[key] ? <span className="count">{counts[key]}</span> : null}
            </button>
          ))}
        </nav>
        <button onClick={() => post('refresh')}>Scan workspace</button>
      </header>

      {progress && (
        <div className={`scan-status ${progress.status}`} role="status">
          <progress aria-label="AI scan progress" max={progress.total || 1} value={progress.total ? progress.completed : isScanning ? undefined : 1} />
          <span>AI scan: {progress.message}</span>
          {progress.total ? <span className="muted">{progress.completed} of {plural(progress.total, 'file')}{progress.errors ? `, ${progress.errors} failed` : ''}</span> : null}
          {isScanning
            ? <button onClick={() => post('cancelDeepScan')}>Cancel scan</button>
            : <button className="icon" aria-label="Dismiss" onClick={() => setProgress(null)}>×</button>}
        </div>
      )}

      <main className={tab === 'findings' && selected ? 'with-inspector' : undefined}>
        {/* Kept mounted so filters and selections survive switching tabs. */}
        <div hidden={tab !== 'findings'} className="pane">
          <FindingsView {...data} relativePaths={relativePaths} selectedId={selected?.id} onSelect={setSelectedId} />
        </div>
        {tab === 'findings' && selected && <FindingInspector key={selected.id} finding={selected} onClose={closeInspector} />}
        <div hidden={tab !== 'aiScan'} className="pane"><AiScanView files={workspaceFiles} run={run} isScanning={isScanning} onStart={startAiScan} /></div>
        {tab === 'dependencies' && <div className="pane"><DependenciesView dependencies={data.dependencies} /></div>}
        {tab === 'threatIntel' && <div className="pane"><ThreatIntelView items={data.threatIntel} /></div>}
        <div hidden={tab !== 'settings'} className="pane">
          <div className="page">
            {aiSettings && <AiSettingsForm settings={aiSettings} status={aiStatus} />}
            <div className="page-head"><h2>Custom rules</h2><button onClick={() => post('openCustomRules')}>Open .codered.json</button></div>
            <p className="muted lead">Rules are saved to .codered.json in the first workspace folder. Open the file to edit or remove them.</p>
            <CustomRuleForm />
          </div>
        </div>
      </main>
    </div>
  );
}
