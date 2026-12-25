import React, { useEffect, useState } from 'react';
import type { ThreatFinding } from '../../core/types';
import { codeExcerpt } from './FindingsView';
import { baseName, post, SeverityMark } from './shared';

interface AIFix {
  explanation: string;
  replacement: string;
  originalLine: string;
}

type FixState = { status: 'idle' | 'loading' } | { status: 'error'; error: string } | { status: 'ready'; fix: AIFix };

/** Mount with key={finding.id}, so each finding starts with a clean fix state. */
export default function FindingInspector({ finding, onClose }: { finding: ThreatFinding; onClose: () => void }) {
  const [state, setState] = useState<FixState>({ status: 'idle' });
  const [instruction, setInstruction] = useState('');

  useEffect(() => {
    const onMessage = ({ data: message }: MessageEvent) => {
      if (message.findingId !== finding.id) return;
      if (message.command === 'aiLoading') setState({ status: 'loading' });
      else if (message.command === 'aiResponse') setState({ status: 'ready', fix: message.response });
      else if (message.command === 'aiError') setState({ status: 'error', error: message.error || 'The AI request failed.' });
    };
    const onKeyDown = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
    window.addEventListener('message', onMessage);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('message', onMessage);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [finding.id, onClose]);

  const requestFix = () => { setState({ status: 'loading' }); post('askAI', { finding }); };
  const refine = (event: React.FormEvent) => {
    event.preventDefault();
    if (!instruction.trim()) return;
    setState({ status: 'loading' });
    post('refineAI', { finding, instruction: instruction.trim() });
  };
  const apply = (fix: AIFix) => {
    post('applyFix', { file: finding.file, line: finding.line, replacement: fix.replacement, originalLine: fix.originalLine, findingId: finding.id });
    onClose();
  };

  // Rule findings prefix the message with the rule name, which is already the heading here.
  const prefix = `${finding.rule}: `;
  const message = finding.message.startsWith(prefix) ? finding.message.slice(prefix.length) : finding.message;
  const guidance = finding.fixSuggestion || finding.fix?.description;
  const cweNumber = finding.cweId?.match(/^CWE-(\d+)$/)?.[1];

  return (
    <aside className="inspector" aria-label="Finding details">
      <header>
        <SeverityMark severity={finding.severity} />
        <h2>{finding.rule}</h2>
        <button className="icon" aria-label="Close details" title="Close (Esc)" onClick={onClose}>×</button>
      </header>
      <button className="link" onClick={() => post('openFile', { file: finding.file, line: finding.line })}>Open {baseName(finding.file)} at line {finding.line + 1}</button>
      <p>{message}</p>
      {codeExcerpt(finding) && <pre className="code">{codeExcerpt(finding)}</pre>}
      {guidance && <section><h3>How to fix it</h3><p>{guidance}</p></section>}
      {(finding.cweId || finding.owaspCategory) && <section>
        <h3>Reference</h3>
        <p>
          {cweNumber ? <a href={`https://cwe.mitre.org/data/definitions/${cweNumber}.html`}>{finding.cweId}</a> : finding.cweId}
          {finding.owaspCategory && <><br />OWASP {finding.owaspCategory}</>}
        </p>
      </section>}

      <section className="ai-fix" aria-live="polite">
        <h3>AI fix</h3>
        {state.status === 'idle' && <>
          <p className="muted">Sends the whole file to your AI provider. Detected secrets are masked unless the model runs on this machine. You review the change before it is applied.</p>
          <button className="primary" onClick={requestFix}>Generate fix</button>
        </>}
        {state.status === 'loading' && <p className="busy">Generating a fix…</p>}
        {state.status === 'error' && <><p className="error">{state.error}</p><button onClick={requestFix}>Try again</button></>}
        {state.status === 'ready' && <>
          <p>{state.fix.explanation}</p>
          <pre className="code diff">
            <span className="removed">{state.fix.originalLine}</span>
            <span className="added">{state.fix.replacement}</span>
          </pre>
          <button className="primary" onClick={() => apply(state.fix)}>Apply fix</button>
          <form className="refine" onSubmit={refine}>
            <input type="text" aria-label="Ask for a different fix" placeholder="Ask for a different fix" value={instruction} onChange={e => setInstruction(e.target.value)} />
            <button type="submit" disabled={!instruction.trim()}>Regenerate</button>
          </form>
        </>}
      </section>
    </aside>
  );
}
