import React from 'react';
import type { ThreatIntelItem } from '../../engines/dynamicIntelEngine';
import { Empty } from './shared';

export default function ThreatIntelView({ items }: { items: ThreatIntelItem[] }) {
  return (
    <div className="page">
      <h2>Threat intel</h2>
      <p className="muted lead">The latest vulnerabilities CISA has seen exploited in the wild. These are news, not findings in your code.</p>
      {items.length === 0 && <Empty title="Threat intel could not be loaded"><p>Check your connection, then reopen the dashboard.</p></Empty>}
      <div className="list">
        {items.map(item => (
          <article key={item.cveID} className="intel">
            <div className="intel-head">
              <a href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(item.cveID)}`}>{item.cveID}</a>
              <strong>{item.vendorProject} {item.product}</strong>
              {item.knownRansomwareCampaignUse === 'Known' && <span className="tag alert">Used by ransomware</span>}
              <time className="muted">Added {item.dateAdded}</time>
            </div>
            <p>{item.shortDescription}</p>
          </article>
        ))}
      </div>
    </div>
  );
}
