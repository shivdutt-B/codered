import React from 'react';

declare const acquireVsCodeApi: () => { postMessage: (message: unknown) => void };
const vscodeApi = acquireVsCodeApi();
export const post = (command: string, payload: Record<string, unknown> = {}) => vscodeApi.postMessage({ command, ...payload });

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export const severityRank = (severity?: string) => {
  const rank = SEVERITIES.indexOf((severity || 'info').toLowerCase() as typeof SEVERITIES[number]);
  return rank < 0 ? SEVERITIES.length : rank;
};
export const titleCase = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
export const plural = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;
export const baseName = (path = '') => path.split(/[\\/]/).pop() || path;

export function groupBy<T>(items: T[], key: (item: T) => string): [string, T[]][] {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const group = groups.get(key(item));
    if (group) group.push(item);
    else groups.set(key(item), [item]);
  }
  return [...groups];
}

/** A letter as well as a colour, like Git's status marks in the Explorer. */
export function SeverityMark({ severity }: { severity?: string }) {
  const name = (severity || 'info').toLowerCase();
  return <span className={`mark ${name}`} role="img" aria-label={titleCase(name)} title={titleCase(name)}>{name[0].toUpperCase()}</span>;
}

/** "3C 1H": how many of each severity a group holds. */
export function SeverityTally({ severities }: { severities: (string | undefined)[] }) {
  const counts = groupBy(severities.map(s => (s || 'info').toLowerCase()), s => s).sort((a, b) => severityRank(a[0]) - severityRank(b[0]));
  return (
    <span className="tally">
      {counts.map(([severity, all]) => <span key={severity} title={`${all.length} ${severity}`}>{all.length}<SeverityMark severity={severity} /></span>)}
    </span>
  );
}

export function Empty({ title, children }: { title: string; children?: React.ReactNode }) {
  return <div className="empty"><strong>{title}</strong>{children}</div>;
}
