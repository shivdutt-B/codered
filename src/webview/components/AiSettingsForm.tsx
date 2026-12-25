import React, { useState } from 'react';
import type { AISettings } from '../../engines/aiProviders';
import { post } from './shared';

export interface AIStatus {
  text: string;
  isError: boolean;
}

type Provider = AISettings['providers'][number];

export default function AiSettingsForm({ settings, status }: { settings: AISettings; status?: AIStatus }) {
  const active = settings.providers.find(provider => provider.id === settings.provider)!;
  // A provider is saved once it can be used, or its model has been changed.
  const saved = settings.providers.filter(p => p.hasKey || p.model !== p.defaultModel || (!p.keyUrl && p.id === active.id));

  return (
    <section className="ai-settings">
      <h2>AI provider</h2>
      <p className="muted lead">Used for AI scans and AI fixes. Keys are kept in VS Code secret storage, one for each provider.</p>
      <div className="provider-fields">
        <form onSubmit={event => event.preventDefault()}>
          <label htmlFor="ai-provider">Provider</label>
          <select id="ai-provider" value={active.id} onChange={e => post('setAIProvider', { provider: e.target.value })}>
            {settings.providers.map(({ id, label, keyUrl }) => <option key={id} value={id}>{label}{keyUrl ? '' : ' (runs on this machine)'}</option>)}
          </select>
        </form>
        {/* Remounts per provider, so a half-typed key can never be saved for another one. */}
        <ProviderFields key={active.id} provider={active} />
      </div>
      <div className="toolbar">
        <button disabled={Boolean(active.keyUrl) && !active.hasKey} onClick={() => post('testAI')}>Test {active.label}</button>
        <span className={status?.isError ? 'error' : 'muted'} role="status">{status?.text}</span>
      </div>

      <h3>Saved keys and models</h3>
      {saved.length === 0 ? <p className="muted">Nothing saved yet. Choose a provider and add its key.</p> : (
        <table className="saved">
          <thead><tr><th>Provider</th><th>Model</th><th>API key</th><th><span hidden>Actions</span></th></tr></thead>
          <tbody>
            {saved.map(p => (
              <tr key={p.id}>
                <td>{p.label}</td>
                <td><code>{p.model}</code></td>
                <td>{!p.keyUrl ? <span className="muted">Not needed</span> : p.hasKey ? <code>••••{p.keyHint}</code> : <span className="muted">No key</span>}</td>
                <td>
                  {p.id === active.id ? <span className="muted">In use</span> : <button aria-label={`Use ${p.label}`} onClick={() => post('setAIProvider', { provider: p.id })}>Use</button>}
                  {p.hasKey && <button aria-label={`Remove ${p.label} key`} onClick={() => post('setAIKey', { provider: p.id, key: '' })}>Remove key</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

function ProviderFields({ provider }: { provider: Provider }) {
  const [key, setKey] = useState('');
  // The chosen Ollama model may not be installed.
  const models = provider.models.includes(provider.model) ? provider.models : [provider.model, ...provider.models];

  const submitKey = (event: React.FormEvent) => {
    event.preventDefault();
    post('setAIKey', { provider: provider.id, key });
    setKey('');
  };

  return (
    <>
      <form onSubmit={event => event.preventDefault()}>
        <label htmlFor="ai-model">Model</label>
        <select id="ai-model" value={provider.model} onChange={e => post('setAIModel', { provider: provider.id, model: e.target.value === provider.defaultModel ? '' : e.target.value })}>
          {models.map(model => <option key={model} value={model}>{model}{model === provider.defaultModel ? ' (default)' : ''}</option>)}
        </select>
        {!provider.keyUrl && provider.models.length === 0 && <span className="muted">No installed models found. Start Ollama and download one, then reopen the dashboard.</span>}
      </form>
      {provider.keyUrl && (
        <form onSubmit={submitKey}>
          <label htmlFor="ai-key">API key</label>
          <div className="toolbar">
            <input id="ai-key" type="password" autoComplete="off" spellCheck={false} placeholder={provider.hasKey ? `Saved ••••${provider.keyHint}. Paste a new key to replace it` : 'Paste your key'} value={key} onChange={e => setKey(e.target.value)} />
            <button className="primary" type="submit" disabled={!key.trim()}>Save key</button>
          </div>
          <a href={provider.keyUrl}>Get a key from {provider.label}</a>
        </form>
      )}
    </>
  );
}
