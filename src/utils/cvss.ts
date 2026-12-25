const WEIGHTS: Record<string, Record<string, number>> = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0 },
  I: { H: 0.56, L: 0.22, N: 0 },
  A: { H: 0.56, L: 0.22, N: 0 }
};
const PRIVILEGES: Record<string, Record<string, number>> = {
  U: { N: 0.85, L: 0.62, H: 0.27 },
  C: { N: 0.85, L: 0.68, H: 0.5 }
};

/** CVSS v3.x base score (https://www.first.org/cvss/v3.1/specification-document), or undefined for a malformed vector. */
export function cvss3BaseScore(vector: string): number | undefined {
  const metrics = Object.fromEntries(vector.split('/').map(part => part.split(':')));
  const weight = (name: string): number => WEIGHTS[name][metrics[name]];
  const scopeChanged = metrics.S === 'C';

  const impactBase = 1 - (1 - weight('C')) * (1 - weight('I')) * (1 - weight('A'));
  const impact = scopeChanged
    ? 7.52 * (impactBase - 0.029) - 3.25 * Math.pow(impactBase - 0.02, 15)
    : 6.42 * impactBase;
  const exploitability = 8.22 * weight('AV') * weight('AC') * weight('UI') * PRIVILEGES[metrics.S]?.[metrics.PR];
  if (Number.isNaN(impact + exploitability)) return undefined;
  if (impact <= 0) return 0;

  const score = Math.min((scopeChanged ? 1.08 : 1) * (impact + exploitability), 10);
  // The spec's round-up, done on integers to avoid floating point drift.
  const scaled = Math.round(score * 100000);
  return scaled % 10000 === 0 ? scaled / 100000 : (Math.floor(scaled / 10000) + 1) / 10;
}
