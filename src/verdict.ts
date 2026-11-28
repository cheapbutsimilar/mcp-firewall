/** Turns findings into a risk score (0-100), a verdict and usage guidance. */
import type { Finding, Guidance, Severity, Verdict } from './types.js';

export const SEVERITY_ORDER: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

export const SEVERITY_WEIGHT: Record<Severity, number> = { info: 0, low: 3, medium: 10, high: 25, critical: 50 };

/** Score bands. A single critical finding (weight 50) is enough to BLOCK. */
export const BLOCK_THRESHOLD = 50;
export const CAUTION_THRESHOLD = 10;
/** Trust signals can never contribute more than this, so they cannot BLOCK on their own. */
export const TRUST_SCORE_CAP = 20;
/** Repeated hits of one rule add 25% each, up to twice the single-hit weight. */
const REPEAT_FACTOR = 0.25;
const REPEAT_CAP = 2;

export function severityRank(s: Severity): number {
  return SEVERITY_ORDER.indexOf(s);
}

function scoreOf(findings: Finding[]): number {
  const byRule = new Map<string, Finding[]>();
  for (const f of findings) {
    const list = byRule.get(f.ruleId) ?? [];
    list.push(f);
    byRule.set(f.ruleId, list);
  }
  let total = 0;
  for (const list of byRule.values()) {
    const weights = list.map((f) => SEVERITY_WEIGHT[f.severity]).sort((a, b) => b - a);
    const top = weights[0] ?? 0;
    const rest = weights.slice(1).reduce((sum, w) => sum + w * REPEAT_FACTOR, 0);
    total += Math.min(top * REPEAT_CAP, top + rest);
  }
  return total;
}

export interface Assessment {
  verdict: Verdict;
  score: number;
}

export function assess(findings: Finding[]): Assessment {
  const trust = findings.filter((f) => f.category === 'trust-signals');
  const technical = findings.filter((f) => f.category !== 'trust-signals');
  const technicalScore = scoreOf(technical);
  const trustScore = Math.min(TRUST_SCORE_CAP, scoreOf(trust));
  const raw = Math.round(technicalScore + trustScore);
  const hasCritical = technical.some((f) => f.severity === 'critical');
  const hasMedium = findings.some((f) => severityRank(f.severity) >= severityRank('medium'));

  if (hasCritical || technicalScore >= BLOCK_THRESHOLD) {
    return { verdict: 'BLOCK', score: Math.min(100, Math.max(BLOCK_THRESHOLD, raw)) };
  }
  if (hasMedium || raw >= CAUTION_THRESHOLD) {
    // Keep the score inside the CAUTION band even when weak trust signals pile up.
    return { verdict: 'CAUTION', score: Math.min(BLOCK_THRESHOLD - 1, Math.max(CAUTION_THRESHOLD, raw)) };
  }
  return { verdict: 'SAFE', score: Math.min(CAUTION_THRESHOLD - 1, raw) };
}

export const UNVERIFIED_LABEL = 'CONTENT NOT VERIFIED';

/**
 * A verdict can only vouch for what was read. When none of the target's content was
 * analysed the result is floored at CAUTION, with the reason as the first guidance step.
 */
export function applyUnverifiedFloor(assessment: Assessment, guidance: Guidance | null, reason: string): { assessment: Assessment; guidance: Guidance } {
  const step = `${UNVERIFIED_LABEL}: ${reason} mcp-firewall has not read the code that would be installed, so this is not a clearance. Obtain the source (clone the repository, download and unpack the archive) and scan that local path before installing.`;
  if (assessment.verdict !== 'SAFE') {
    return { assessment, guidance: { summary: guidance!.summary, steps: [step, ...guidance!.steps] } };
  }
  return {
    assessment: { verdict: 'CAUTION', score: Math.max(CAUTION_THRESHOLD, assessment.score) },
    guidance: {
      summary: 'Content not verified. No finding does not mean safe here: nothing that would be installed was analysed. Do not install on the basis of this result; ask the user.',
      steps: [step],
    },
  };
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) =>
    severityRank(b.severity) - severityRank(a.severity)
    || a.ruleId.localeCompare(b.ruleId)
    || (a.file ?? '').localeCompare(b.file ?? '')
    || (a.line ?? 0) - (b.line ?? 0));
}

/** Conditional-usage guidance: what to remove or verify before installing. */
export function buildGuidance(verdict: Verdict, findings: Finding[]): Guidance | null {
  if (verdict === 'SAFE') return null;
  const relevant = sortFindings(findings).filter((f) => severityRank(f.severity) >= severityRank('low'));
  const steps: string[] = [];
  const seen = new Set<string>();
  for (const f of relevant) {
    if (seen.has(f.ruleId)) continue;
    seen.add(f.ruleId);
    const where = relevant.filter((x) => x.ruleId === f.ruleId && x.file).slice(0, 3)
      .map((x) => (x.line ? `${x.file}:${x.line}` : x.file)).join(', ');
    const more = relevant.filter((x) => x.ruleId === f.ruleId).length - 3;
    const location = where ? ` [${where}${more > 0 ? `, +${more} more` : ''}]` : '';
    steps.push(`${f.ruleId} ${f.title}${location}: ${f.remediation}`);
    if (steps.length >= 12) break;
  }
  if (verdict === 'BLOCK') {
    steps.push('Re-run mcp-firewall after the items above are removed; install only once the verdict is SAFE or every remaining CAUTION item has been verified by a human.');
    return {
      summary: 'Do NOT install. The target contains patterns that are malicious or indistinguishable from malware. Stop and tell the user what was found; do not attempt a partial install.',
      steps,
    };
  }
  steps.push('If you proceed: pin an exact version / commit, install with lifecycle scripts disabled (e.g. `npm install --ignore-scripts`), and grant the minimum permissions.');
  return {
    summary: 'Install only after the points below have been verified. Ask the user for explicit confirmation and show them these findings first.',
    steps,
  };
}
