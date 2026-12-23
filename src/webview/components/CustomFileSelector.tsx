import React, { useMemo, useState } from 'react';
import type { WorkspaceFile } from '../../core/types';

interface CustomFileSelectorProps {
  files: WorkspaceFile[];
  selectedFiles: string[];
  onChange: (files: string[]) => void;
  disabled?: boolean;
}

const fileKey = (file: string) => file.replace(/\\/g, '/').toLowerCase();

export default function CustomFileSelector({ files, selectedFiles, onChange, disabled = false }: CustomFileSelectorProps) {
  const [query, setQuery] = useState('');
  const selectedKeys = useMemo(() => new Set(selectedFiles.map(fileKey)), [selectedFiles]);
  const visibleFiles = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    if (!normalizedQuery) return files;
    return files.filter(file => file.relativePath.toLowerCase().includes(normalizedQuery));
  }, [files, query]);

  const toggleFile = (file: WorkspaceFile) => {
    if (disabled) return;
    const key = fileKey(file.path);
    const next = selectedKeys.has(key)
      ? selectedFiles.filter(selected => fileKey(selected) !== key)
      : [...selectedFiles, file.path];
    onChange(next);
  };

  const selectVisible = () => {
    const next = [...selectedFiles];
    const selected = new Set(next.map(fileKey));
    visibleFiles.forEach(file => {
      if (!selected.has(fileKey(file.path))) next.push(file.path);
    });
    onChange(next);
  };

  return (
    <div className="file-selector">
      <div className="file-selector-toolbar">
        <input
          type="search"
          aria-label="Filter workspace files"
          placeholder="Filter files..."
          value={query}
          onChange={event => setQuery(event.target.value)}
          disabled={disabled}
        />
        <span className="muted-text">{selectedFiles.length} selected</span>
        <button type="button" onClick={selectVisible} disabled={disabled || visibleFiles.length === 0}>Select visible</button>
        <button type="button" onClick={() => onChange([])} disabled={disabled || selectedFiles.length === 0}>Clear</button>
      </div>

      <div className="file-selector-list" role="listbox" aria-label="Workspace code files" aria-multiselectable="true">
        {visibleFiles.map(file => {
          const selected = selectedKeys.has(fileKey(file.path));
          return (
            <button
              type="button"
              role="option"
              aria-selected={selected}
              key={file.path}
              className={`file-selector-row ${selected ? 'selected' : ''}`}
              onClick={() => toggleFile(file)}
              disabled={disabled}
            >
              <span className={`file-selector-check ${selected ? 'checked' : ''}`} aria-hidden="true">{selected ? '✓' : ''}</span>
              <span className="file-selector-copy">
                <strong>{file.name}</strong>
                <small>{file.relativePath}</small>
              </span>
              <span className="file-extension">{file.extension || 'file'}</span>
            </button>
          );
        })}
        {visibleFiles.length === 0 && <div className="file-selector-empty">No supported code files match this filter.</div>}
      </div>
    </div>
  );
}
