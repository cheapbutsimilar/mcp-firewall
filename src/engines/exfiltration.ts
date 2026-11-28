/**
 * Engine 4: exfiltration.
 * Correlates reads of sensitive data (sources) with ways to ship it out (sinks)
 * and reports each combination as ONE finding instead of two unrelated ones.
 */
import { isExecutable } from '../files.js';
import type { Engine, Finding, PatternSpec, Rule, ScanContext, ScanFile, Severity } from '../types.js';
import { snippet } from '../util/text.js';
import { toFinding } from './runner.js';
import { EGRESS_DESTINATIONS, NETWORK_CALLS, SENSITIVE_SOURCES } from './signatures.js';

const category = 'exfiltration' as const;

/** A generic network call only forms a chain with a source this many lines away or closer. */
export const PROXIMITY_LINES = 40;

export interface Hit {
  file: string;
  /** First line the label was seen on. */
  line: number;
  /** Every line the label was seen on. */
  lines: number[];
  label: string;
  text: string;
  weak: boolean;
}

const COMMENT_LINE = /^\s*(\/\/|#(?!!)|\*|\/\*|<!--|--\s|;)/;

function collect(file: ScanFile, specs: PatternSpec[]): Hit[] {
  const hits = new Map<string, Hit>();
  // Comments in code describe behaviour; they do not perform it. Instruction files are prose, so every line counts.
  const skipComments = file.kind !== 'markdown';
  for (let i = 0; i < file.lines.length; i++) {
    const line = file.lines[i]!;
    if (line.length === 0 || (skipComments && COMMENT_LINE.test(line))) continue;
    for (const spec of specs) {
      spec.re.lastIndex = 0;
      if (!spec.re.test(line)) continue;
      const label = spec.label ?? 'match';
      const existing = hits.get(label);
      if (existing) existing.lines.push(i + 1);
      else hits.set(label, { file: file.path, line: i + 1, lines: [i + 1], label, text: line, weak: spec.severity === 'low' });
    }
  }
  return [...hits.values()];
}

function nearest(a: Hit[], b: Hit[]): { distance: number; source: Hit; sink: Hit } | undefined {
  let best: { distance: number; source: Hit; sink: Hit } | undefined;
  for (const source of a) {
    for (const sink of b) {
      for (const x of source.lines) {
        for (const y of sink.lines) {
          const distance = Math.abs(x - y);
          if (!best || distance < best.distance) best = { distance, source, sink };
        }
      }
    }
  }
  return best;
}

const applies = (f: ScanFile): boolean => isExecutable(f) || f.isAgentDoc || f.kind === 'config';

export const rules: Rule[] = [
  {
    id: 'EX-001', category, severity: 'medium',
    title: 'Access to sensitive credentials',
    description: 'Code references credential stores (~/.ssh, ~/.aws, ~/.kube, browser cookies, OS keychain, wallets, agent tokens) with no outbound channel next to it. Low for weaker sources that ordinary tools also read (.env, .npmrc / .netrc, /etc/passwd).',
    remediation: 'Confirm the tool genuinely needs this secret and that it stays local. Run it with a scoped, throw-away credential or deny access to the path.',
    applies,
  },
  {
    id: 'EX-002', category, severity: 'medium',
    title: 'Suspicious egress destination',
    description: 'Code talks to a destination commonly used for data theft or C2: Discord / Telegram / Slack webhooks, paste sites, ngrok-style tunnels, request-capture services, anonymous file drops or a raw public IP address.',
    remediation: 'Verify who controls the endpoint and what is sent to it. Remove the call or block the host before installing.',
    applies,
  },
  {
    id: 'EX-003', category, severity: 'critical',
    title: 'Credential exfiltration chain',
    description: 'One file both reads sensitive credentials and sends data out; source and sink are reported as a single finding. Critical with a suspicious destination, high with a generic network call nearby, one step lower for weak sources.',
    remediation: 'Do not install until the data flow is disproved. Remove the credential read or the outbound call; rotate any secret that was reachable if this already ran.',
    applies,
  },
  {
    id: 'EX-004', category, severity: 'high',
    title: 'Credential access and suspicious egress in one package',
    description: 'One file reads sensitive credentials and a different file in the same package talks to a suspicious destination (cross-file source + sink reported as one finding).',
    remediation: 'Trace the data flow between the two files. Install only if the credential demonstrably never reaches the outbound call.',
    applies,
  },
];

const byId = new Map(rules.map((r) => [r.id, r]));
const describe = (hits: Hit[]): string => hits.slice(0, 6).map((h) => `${h.label} (${h.file}:${h.line})`).join('; ');
const lower: Record<Severity, Severity> = { critical: 'high', high: 'medium', medium: 'low', low: 'low', info: 'info' };

function run(ctx: ScanContext): Finding[] {
  const findings: Finding[] = [];
  const loneSources: Array<{ file: ScanFile; hits: Hit[] }> = [];
  const loneSinks: Array<{ file: ScanFile; hits: Hit[] }> = [];

  for (const file of ctx.files) {
    if (!applies(file)) continue;
    const sources = collect(file, SENSITIVE_SOURCES);
    const sinks = collect(file, EGRESS_DESTINATIONS);
    if (sources.length === 0 && sinks.length === 0) continue;
    const allWeak = sources.every((s) => s.weak);

    if (sources.length > 0 && sinks.length > 0) {
      const pair = nearest(sources, sinks)!;
      findings.push(toFinding(byId.get('EX-003')!, {
        line: pair.source.line,
        snippet: snippet(`${pair.source.text.trim()} ⇒ ${pair.sink.text.trim()}`),
        severity: allWeak ? 'high' : 'critical',
        detail: `Sources: ${describe(sources)}. Sinks: ${describe(sinks)}.`,
      }, file));
      continue;
    }
    if (sources.length > 0) {
      const pair = nearest(sources, collect(file, NETWORK_CALLS));
      if (pair && pair.distance <= PROXIMITY_LINES) {
        findings.push(toFinding(byId.get('EX-003')!, {
          line: pair.source.line,
          snippet: snippet(`${pair.source.text.trim()} ⇒ ${pair.sink.text.trim()}`),
          severity: allWeak ? 'medium' : 'high',
          detail: `Sources: ${describe(sources)}. Network call ${pair.distance} line(s) away: ${pair.sink.label} (${file.path}:${pair.sink.line}).`,
        }, file));
      } else {
        loneSources.push({ file, hits: sources });
      }
      continue;
    }
    loneSinks.push({ file, hits: sinks });
  }

  if (loneSources.length > 0 && loneSinks.length > 0) {
    const sources = loneSources.flatMap((s) => s.hits);
    const sinks = loneSinks.flatMap((s) => s.hits);
    const rule = byId.get('EX-004')!;
    findings.push(toFinding(rule, {
      line: sources[0]!.line,
      snippet: snippet(`${sources[0]!.text.trim()} ⇒ ${sinks[0]!.text.trim()}`),
      severity: sources.every((s) => s.weak) ? lower[rule.severity] : rule.severity,
      detail: `Sources: ${describe(sources)}. Sinks: ${describe(sinks)}.`,
    }, loneSources[0]!.file));
    return findings;
  }

  for (const { file, hits } of loneSources) {
    findings.push(toFinding(byId.get('EX-001')!, {
      line: hits[0]!.line, snippet: snippet(hits[0]!.text),
      severity: hits.every((h) => h.weak) ? 'low' : 'medium',
      detail: `Accessed: ${describe(hits)}.`,
    }, file));
  }
  for (const { file, hits } of loneSinks) {
    findings.push(toFinding(byId.get('EX-002')!, {
      line: hits[0]!.line, snippet: snippet(hits[0]!.text), detail: `Destination: ${describe(hits)}.`,
    }, file));
  }
  return findings;
}

export const engine: Engine = { id: category, title: 'Exfiltration', rules, run };
