import React, { useEffect, useMemo, useState } from 'react';
import './styles.css';
import CustomFileSelector from './components/CustomFileSelector';
import CustomRuleForm from './components/CustomRuleForm';
import { securityGrade } from '../utils/grade';
import type { ThreatIntelItem } from '../engines/dynamicIntelEngine';
import type { DependencyVulnerability, FileProcessingItem, WorkspaceFile } from '../core/types';

declare const acquireVsCodeApi: any;
const vscodeApi = acquireVsCodeApi();

interface ThreatFinding {
  id: string;
  rule: string;
  message: string;
  severity: string;
  category?: string;
  file?: string;
  line: number;
  startCol: number;
  endCol: number;
  match?: string;
  cweId?: string;
  isAI?: boolean;
}

interface DashboardData {
  findings: ThreatFinding[];
  dependencies: DependencyVulnerability[];
  totalThreats: number;
  bySeverity: Record<string, number>;
  byCategory: Record<string, number>;
  scanTimestamp: string;
  filesScanned: number;
  threatIntel: ThreatIntelItem[];
}

interface AIFixResponse {
  explanation: string;
  replacement: string;
  originalLine: string;
}

interface DeepScanProgress {
  status: 'running' | 'completed' | 'failed' | 'cancelled';
  scope: 'file' | 'openFiles' | 'workspace' | 'selected';
  total: number;
  completed: number;
  currentFile?: string;
  findings: number;
  errors: number;
  message: string;
  files?: FileProcessingItem[];
  error?: string;
}

const emptyData: DashboardData = {
  findings: [], dependencies: [], totalThreats: 0, bySeverity: {}, byCategory: {}, scanTimestamp: '', filesScanned: 0, threatIntel: []
};

export default function App() {
  const [data, setData] = useState<DashboardData>(emptyData);
  const [activeTab, setActiveTab] = useState<'dashboard' | 'fileProcessing' | 'aiInsights' | 'dependencies' | 'threatIntel' | 'customRules'>('dashboard');
  const [filter, setFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [selectedFinding, setSelectedFinding] = useState<ThreatFinding | null>(null);
  const [showDeepScanMenu, setShowDeepScanMenu] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState<DeepScanProgress | null>(null);
  const [aiLoadingForFix, setAiLoadingForFix] = useState(false);
  const [aiFixResponse, setAiFixResponse] = useState<AIFixResponse | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiFindingId, setAiFindingId] = useState<string | null>(null);
  const [refinement, setRefinement] = useState('');
  const [workspaceFiles, setWorkspaceFiles] = useState<WorkspaceFile[]>([]);
  const [selectedFiles, setSelectedFiles] = useState<string[]>([]);
  const [processingFiles, setProcessingFiles] = useState<FileProcessingItem[]>([]);

  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      const msg = event.data;
      if (msg.command === 'updateData') {
        setData(msg.data);
      } else if (msg.command === 'workspaceFiles') {
        setWorkspaceFiles(msg.files || []);
        setSelectedFiles(current => current.filter(file => (msg.files || []).some((workspaceFile: WorkspaceFile) => workspaceFile.path === file)));
      } else if (msg.command === 'aiLoading' && msg.findingId === aiFindingId) {
        setAiLoadingForFix(true);
        setAiFixResponse(null);
        setAiError(null);
      } else if (msg.command === 'aiResponse' && msg.findingId === aiFindingId) {
        setAiLoadingForFix(false);
        setAiError(null);
        setAiFixResponse(msg.response);
      } else if (msg.command === 'aiError' && msg.findingId === aiFindingId) {
        setAiLoadingForFix(false);
        setAiFixResponse(null);
        setAiError(msg.error || 'The AI request failed.');
      } else if (msg.command === 'deepScanProgress') {
        const progress = msg.progress as DeepScanProgress;
        setScanProgress(progress);
        setIsScanning(progress.status === 'running');
        if (progress.files) setProcessingFiles(progress.files);
      }
    };
    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, [aiFindingId]);

  // Asks for the initial data once the listener above is attached.
  useEffect(() => { vscodeApi.postMessage({ command: 'ready' }); }, []);

  const health = securityGrade(data.bySeverity, data.filesScanned);

  useEffect(() => {
    setAiLoadingForFix(false);
    setAiFixResponse(null);
    setAiError(null);
    setAiFindingId(null);
    setRefinement('');
  }, [selectedFinding?.id]);

  const handleDeepScan = (scope: 'workspace' | 'openFiles' | 'file') => {
    setShowDeepScanMenu(false);
    setIsScanning(true);
    setScanProgress({ status: 'running', scope, total: 0, completed: 0, findings: 0, errors: 0, message: 'Starting deep scan...' });
    vscodeApi.postMessage({ command: 'runDeepScan', scope });
  };

  const startSelectedScan = () => {
    if (selectedFiles.length === 0) return;
    setActiveTab('fileProcessing');
    setShowDeepScanMenu(false);
    setIsScanning(true);
    setProcessingFiles(selectedProcessingFiles);
    setScanProgress({ status: 'running', scope: 'selected', total: selectedFiles.length, completed: 0, findings: 0, errors: 0, message: `Preparing ${selectedFiles.length} selected file(s)...` });
    vscodeApi.postMessage({ command: 'runDeepScan', scope: 'selected', files: selectedFiles });
  };

  const selectedProcessingFiles = useMemo<FileProcessingItem[]>(() => selectedFiles.map(path => {
    const file = workspaceFiles.find(candidate => candidate.path === path);
    return {
      path,
      relativePath: file?.relativePath || path,
      name: file?.name || path.split(/[\\/]/).pop() || path,
      status: 'queued' as const,
      findings: 0,
      bySeverity: {}
    };
  }), [selectedFiles, workspaceFiles]);

  const openFile = (file: string, line: number) => {
    vscodeApi.postMessage({ command: 'openFile', file, line });
  };

  const filteredFindings = useMemo(() => {
    let list = data.findings;
    if (activeTab === 'aiInsights') list = list.filter(f => f.isAI);
    if (activeTab === 'dashboard') list = list.filter(f => !f.isAI);
    if (filter !== 'all') list = list.filter(f => (f.severity || '').toLowerCase() === filter);
    if (search) {
      const query = search.toLowerCase();
      list = list.filter(f => f.message.toLowerCase().includes(query) || f.rule.toLowerCase().includes(query));
    }
    return list;
  }, [data.findings, filter, search, activeTab]);

  const requestFix = () => {
    if (!selectedFinding) return;
    setAiLoadingForFix(true);
    setAiFixResponse(null);
    setAiError(null);
    setAiFindingId(selectedFinding.id);
    vscodeApi.postMessage({ command: 'askAI', finding: selectedFinding });
  };

  return (
    <div className="dashboard">
      <div className="header">
        <h1>Codered</h1>
        <div className="tabs">
          <button className={`tab-btn ${activeTab === 'dashboard' ? 'active' : ''}`} onClick={() => setActiveTab('dashboard')}>Dashboard</button>
          <button className={`tab-btn ai-tab ${activeTab === 'aiInsights' ? 'active' : ''}`} onClick={() => setActiveTab('aiInsights')}>AI Insights</button>
          <button className={`tab-btn ${activeTab === 'fileProcessing' ? 'active' : ''}`} onClick={() => setActiveTab('fileProcessing')}>File Processing</button>
          <button className={`tab-btn ${activeTab === 'dependencies' ? 'active' : ''}`} onClick={() => setActiveTab('dependencies')}>Dependencies{data.dependencies.length > 0 && <span className="tab-count">{data.dependencies.length}</span>}</button>
          <button className={`tab-btn ${activeTab === 'threatIntel' ? 'active' : ''}`} onClick={() => setActiveTab('threatIntel')}>Threat Intel</button>
          <button className={`tab-btn ${activeTab === 'customRules' ? 'active' : ''}`} onClick={() => setActiveTab('customRules')}>Settings</button>
        </div>
        <div className="controls">
          <span className="muted-text">{data.filesScanned} files scanned</span>
          <div className="scan-menu-wrap">
            <button className="ai-btn" disabled={isScanning} onClick={() => setShowDeepScanMenu(!showDeepScanMenu)}>
              {isScanning ? 'Scanning...' : 'Run AI Deep Scan'}
            </button>
             {showDeepScanMenu && !isScanning && <div className="dropdown-menu">
               <button onClick={() => handleDeepScan('openFiles')}>Scan Open Editor Files</button>
               <button onClick={() => handleDeepScan('file')}>Scan Active File Only</button>
               <button onClick={() => { setActiveTab('fileProcessing'); setShowDeepScanMenu(false); }}>Select Files for AI Analysis</button>
               <button onClick={() => handleDeepScan('workspace')}>Scan Entire Workspace</button>
            </div>}
          </div>
          <button onClick={() => vscodeApi.postMessage({ command: 'refresh' })}>Refresh</button>
        </div>
      </div>

      {scanProgress && (
        <div className={`progress-banner progress-${scanProgress.status}`}>
          <div className="progress-copy">
            <strong>{scanProgress.status === 'running' ? 'AI deep scan in progress' : scanProgress.status === 'completed' ? 'AI deep scan finished' : scanProgress.status === 'cancelled' ? 'AI deep scan cancelled' : 'AI deep scan failed'}</strong>
            <span>{scanProgress.message}</span>
          </div>
          <div className="progress-bar-container"><div className="progress-fill" style={{ width: `${scanProgress.total ? Math.round(scanProgress.completed / scanProgress.total * 100) : 0}%` }} /></div>
          <span className="progress-count">{scanProgress.completed}/{scanProgress.total || '-'} files{scanProgress.errors ? ` · ${scanProgress.errors} error${scanProgress.errors === 1 ? '' : 's'}` : ''}</span>
          {isScanning && <button className="small-btn" onClick={() => vscodeApi.postMessage({ command: 'cancelDeepScan' })}>Cancel</button>}
        </div>
      )}

      <div className="layout-grid">
        {(activeTab === 'dashboard' || activeTab === 'aiInsights') && <>
          <div className="cards">
            <div className="card grade-card"><div className="card-title">Security Health</div><div className="card-value" style={{ color: health.color }}>{health.grade}</div><span className="subtle-text">{health.reason}</span></div>
            <div className="card"><div className="card-title">Total Threats</div><div className="card-value">{data.totalThreats}</div></div>
            <div className="card crit"><div className="card-title">Critical</div><div className="card-value">{data.bySeverity.critical || 0}</div></div>
            <div className="card high"><div className="card-title">High</div><div className="card-value">{data.bySeverity.high || 0}</div></div>
          </div>
          <div className="filter-tags">
            <div className="filter-group">
              <input type="text" placeholder="Search threats..." value={search} onChange={e => setSearch(e.target.value)} />
              {['all', 'critical', 'high', 'medium', 'low'].map(value => <button key={value} className={`filter-tag ${filter === value ? 'active' : ''}`} onClick={() => setFilter(value)}>{value[0].toUpperCase() + value.slice(1)}</button>)}
            </div>
            <button onClick={() => vscodeApi.postMessage({ command: 'exportReport' })}>Export HTML Report</button>
          </div>
          <div className="table-container"><table>
            <thead><tr><th>Severity</th><th>Vulnerability</th><th>Location</th><th>Action</th></tr></thead>
            <tbody>
              {filteredFindings.map(f => <tr key={f.id} className="clickable" onClick={() => setSelectedFinding(f)}>
                <td><span className={`badge ${(f.severity || 'info').toLowerCase()}`}>{f.severity}</span>{f.isAI && <span className="ai-sparkle">AI</span>}</td>
                <td><strong>{f.rule}</strong><br /><span className="subtle-text">{f.cweId || 'Static Analysis'}</span></td>
                <td><a href="#" className="file-link" onClick={e => { e.preventDefault(); e.stopPropagation(); openFile(f.file || '', f.line); }}>{f.file?.split(/[\\/]/).pop()}:{f.line + 1}</a></td>
                <td><button onClick={e => { e.stopPropagation(); setSelectedFinding(f); }}>View and Fix</button></td>
              </tr>)}
              {filteredFindings.length === 0 && <tr><td colSpan={4} className="empty-cell">No findings to display.</td></tr>}
            </tbody>
          </table></div>
        </>}

        {activeTab === 'fileProcessing' && <div className="processing-screen">
          <div className="processing-heading">
            <div>
              <span className="eyebrow">AI DEEP SCAN</span>
              <h2>File processing</h2>
              <p className="muted-text">Choose workspace code files to analyze, then follow each file as it moves through the AI scan.</p>
            </div>
            <button className="ai-btn" onClick={startSelectedScan} disabled={isScanning || selectedFiles.length === 0}>
              {isScanning ? 'Analysis in progress...' : `Analyze ${selectedFiles.length || ''} selected file${selectedFiles.length === 1 ? '' : 's'}`}
            </button>
          </div>

          <div className="card selector-card">
            <div className="section-heading"><div><h3>Select files for AI analysis</h3><p className="muted-text">The list is generated from supported files in the current workspace.</p></div><button onClick={() => vscodeApi.postMessage({ command: 'requestWorkspaceFiles' })}>Refresh file list</button></div>
            <CustomFileSelector files={workspaceFiles} selectedFiles={selectedFiles} onChange={setSelectedFiles} disabled={isScanning} />
          </div>

          <div className="processing-summary">
            <div className="card"><div className="card-title">Files in run</div><div className="card-value">{processingFiles.length || selectedProcessingFiles.length}</div></div>
            <div className="card"><div className="card-title">Completed</div><div className="card-value">{processingFiles.filter(file => file.status === 'completed').length}</div></div>
            <div className="card"><div className="card-title">Findings</div><div className="card-value">{processingFiles.reduce((total, file) => total + file.findings, 0)}</div></div>
            <div className="card high"><div className="card-title">Errors</div><div className="card-value">{processingFiles.filter(file => file.status === 'failed').length}</div></div>
          </div>

          <div className="table-container file-processing-table"><table>
            <thead><tr><th>File</th><th>Status</th><th>Total</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Info</th></tr></thead>
            <tbody>
              {(processingFiles.length ? processingFiles : selectedProcessingFiles).map(file => <tr key={file.path}>
                <td><strong>{file.name}</strong><br /><span className="subtle-text file-path">{file.relativePath}</span></td>
                <td><span className={`processing-status status-${file.status}`}>{file.status === 'processing' && <span className="status-spinner" />}{file.status}</span>{file.error && <small className="processing-error">{file.error}</small>}</td>
                <td><strong>{file.findings}</strong></td>
                {['critical', 'high', 'medium', 'low', 'info'].map(severity => <td key={severity}><span className={`severity-count ${severity}`}>{file.bySeverity[severity] || 0}</span></td>)}
              </tr>)}
              {(processingFiles.length === 0 && selectedProcessingFiles.length === 0) && <tr><td colSpan={8} className="empty-cell">Select one or more files above to prepare an AI analysis run.</td></tr>}
            </tbody>
          </table></div>
        </div>}

        {activeTab === 'dependencies' && <div className="card">
          <div className="section-heading"><div><h3>Vulnerable Dependencies</h3><p className="muted-text">Results from the last dependency scan (OSV.dev).</p></div><button onClick={() => vscodeApi.postMessage({ command: 'scanDependencies' })}>Scan dependencies</button></div>
          <div className="table-container"><table>
            <thead><tr><th>Package</th><th>Version</th><th>Severity</th><th>CVE</th><th>Fixed In</th><th>Description</th></tr></thead>
            <tbody>
              {data.dependencies.map(d => <tr key={`${d.fileUri}-${d.packageName || d.dependencyName}-${d.currentVersion}-${d.id}`}>
                <td><strong>{d.packageName || d.dependencyName}</strong></td>
                <td>{d.currentVersion}</td>
                <td><span className={`badge ${(d.severity || 'info').toLowerCase()}`}>{d.severity}</span></td>
                <td>{d.cveId || d.cve || d.id}</td>
                <td>{d.fixedVersion || '—'}</td>
                <td className="subtle-text">{d.description}</td>
              </tr>)}
              {data.dependencies.length === 0 && <tr><td colSpan={6} className="empty-cell">No vulnerable dependencies to show. Select "Scan dependencies" to check again.</td></tr>}
            </tbody>
          </table></div>
        </div>}

        {activeTab === 'threatIntel' && <div className="card">
          <div className="section-heading"><div><h3>Recently Exploited Vulnerabilities</h3><p className="muted-text">The latest entries in CISA's Known Exploited Vulnerabilities catalog. These are not findings in your code.</p></div></div>
          <div className="table-container"><table>
            <thead><tr><th>CVE</th><th>Product</th><th>Added</th><th>Ransomware</th><th>Description</th></tr></thead>
            <tbody>
              {data.threatIntel.map(item => <tr key={item.cveID}>
                <td><a className="file-link" href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(item.cveID)}`}>{item.cveID}</a></td>
                <td><strong>{item.vendorProject}</strong><br /><span className="subtle-text">{item.product}</span></td>
                <td>{item.dateAdded}</td>
                <td>{item.knownRansomwareCampaignUse || 'Unknown'}</td>
                <td className="subtle-text">{item.shortDescription}</td>
              </tr>)}
              {data.threatIntel.length === 0 && <tr><td colSpan={5} className="empty-cell">Threat intel is unavailable. Check your connection and reopen the dashboard.</td></tr>}
            </tbody>
          </table></div>
        </div>}

        {activeTab === 'customRules' && <>
          <div className="card settings-card">
            <div className="section-heading"><div><h3>AI provider key</h3><p className="muted-text">Needed for DeepSeek. The key is kept in VS Code secret storage, not in settings.</p></div><button onClick={() => vscodeApi.postMessage({ command: 'setApiKey' })}>Set API key</button></div>
          </div>
          <div className="card settings-card">
            <div className="section-heading"><div><h3>Custom Workspace Rules</h3><p className="muted-text">Rules are saved to .codered.json in the first workspace folder. Open that file to edit or remove them.</p></div><button onClick={() => vscodeApi.postMessage({ command: 'openCustomRules' })}>Open .codered.json</button></div>
            <CustomRuleForm postMessage={message => vscodeApi.postMessage(message)} />
          </div>
        </>}
      </div>

      {selectedFinding && <>
        <div className="fix-panel-overlay" onClick={() => setSelectedFinding(null)} />
        <div className="fix-panel">
          <div className="fix-panel-header"><h2>{selectedFinding.isAI ? 'AI Remediation' : 'Vulnerability Detail'}</h2><button className="close-btn" onClick={() => setSelectedFinding(null)}>×</button></div>
          <div className="fix-panel-content">
            <div className="fix-section"><h4>Description</h4><p>{selectedFinding.message}</p><a href="#" className="file-link" onClick={e => { e.preventDefault(); openFile(selectedFinding.file || '', selectedFinding.line); }}>Open File: {selectedFinding.file?.split(/[\\/]/).pop()}:{selectedFinding.line + 1}</a></div>

            {!aiFixResponse && !aiLoadingForFix && !aiError && <div className="fix-section ai-callout"><h3>Generate a contextual AI fix</h3><p>The complete file is sent to your configured AI provider. Detected secrets are masked first unless the model runs locally. The result is a minimal replacement plus a separate explanation for review.</p><button className="ai-btn btn-massive" onClick={requestFix}>Generate Fix with AI</button></div>}
            {aiLoadingForFix && <div className="fix-section ai-loading"><div className="loading-dot">AI</div><strong>Generating a secure patch...</strong><span>Reading the complete file and checking the affected line.</span></div>}
            {aiError && <div className="fix-error"><strong>Could not generate a fix</strong><p>{aiError}</p><button onClick={requestFix}>Try again</button></div>}

          {aiFixResponse && <div className="fix-section">
              <h4>Proposed Fix</h4>
              <div className="ai-explanation"><strong>Why this change</strong><p>{aiFixResponse.explanation}</p></div>
              <div className="diff-view">
                <div className="diff-title">Original code</div><div className="diff-pane diff-removed">{aiFixResponse.originalLine || selectedFinding.match || 'Exact source line unavailable'}</div>
                <div className="diff-title patch-title">Secure replacement</div><div className="diff-pane diff-added">{aiFixResponse.replacement}</div>
              </div>
              <div className="chat-refine-box"><p>Refine this fix (optional)</p><div className="chat-input-group"><input type="text" placeholder="e.g. Use AcmeLogger instead" value={refinement} onChange={e => setRefinement(e.target.value)} /><button disabled={!refinement.trim()} onClick={() => { setAiLoadingForFix(true); setAiFixResponse(null); setAiFindingId(selectedFinding.id); vscodeApi.postMessage({ command: 'refineAI', finding: selectedFinding, instruction: refinement.trim() }); }}>Refine</button></div></div>
            </div>}
          </div>
          {aiFixResponse && <div className="fix-panel-footer"><button className="ai-btn btn-massive" onClick={() => { vscodeApi.postMessage({ command: 'applyFix', file: selectedFinding.file, line: selectedFinding.line, replacement: aiFixResponse.replacement, originalLine: aiFixResponse.originalLine, findingId: selectedFinding.id }); setSelectedFinding(null); }}>Apply Secure Patch</button></div>}
        </div>
      </>}
    </div>
  );
}
