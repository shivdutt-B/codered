export interface SecurityGrade {
  grade: 'A' | 'B' | 'C' | 'D' | 'F' | '–';
  reason: string;
  color: string;
}

/** The worst severity present sets the grade, so many minor findings never look worse than one critical. */
export function securityGrade(bySeverity: Record<string, number>, filesScanned: number): SecurityGrade {
  if (bySeverity.critical) return { grade: 'F', reason: 'Critical findings open', color: 'var(--crit)' };
  if (bySeverity.high) return { grade: 'D', reason: 'High findings open', color: 'var(--high)' };
  if (bySeverity.medium) return { grade: 'C', reason: 'Medium findings open', color: 'var(--med)' };
  if (bySeverity.low) return { grade: 'B', reason: 'Low findings open', color: 'var(--low)' };
  if (filesScanned === 0) return { grade: '–', reason: 'Nothing scanned yet', color: 'var(--text-muted)' };
  return { grade: 'A', reason: 'No open findings', color: 'var(--low)' };
}
