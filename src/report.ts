/** Human-readable text report. */
import { ALL_RULES } from './engines/index.js';
import type { Finding, ScanResult, Severity, Verdict } from './types.js';
import { severityRank } from './verdict.js';

export interface TextOptions {
  verbose?: boolean;
  color?: boolean;
}

const CODES = { red: 31, green: 32, yellow: 33, blue: 34, magenta: 35, cyan: 36, gray: 90, bold: 1 } as const;

function painter(enabled: boolean) {
  return (text: string, ...styles: Array<keyof typeof CODES>): string =>
    enabled ? `${styles.map((s) => `\u001b[${CODES[s]}m`).join('')}${text}\u001b[0m` : text;
}

const VERDICT_STYLE: Record<Verdict, keyof typeof CODES> = { SAFE: 'green', CAUTION: 'yellow', BLOCK: 'red' };
const VERDICT_MARK: Record<Verdict, string> = { SAFE: '✔', CAUTION: '▲', BLOCK: '✖' };
const SEVERITY_STYLE: Record<Severity, keyof typeof CODES> = { info: 'gray', low: 'blue', medium: 'yellow', high: 'magenta', critical: 'red' };
const VERDICT_LINE: Record<Verdict, string> = {
  SAFE: 'No blocking issues found by static analysis.',
  CAUTION: 'Install only after verifying the items below.',
  BLOCK: 'Do NOT install.',
};

function wrap(text: string, indent: string, width = 96): string {
  const words = text.split(/\s+/);
  const lines: string[] = [];
  let line = '';
  for (const w of words) {
    if (line && (line.length + w.length + 1) > width - indent.length) {
      lines.push(line);
      line = w;
    } else {
      line = line ? `${line} ${w}` : w;
    }
  }
  if (line) lines.push(line);
  return lines.map((l) => indent + l).join('\n');
}

function formatFinding(f: Finding, paint: ReturnType<typeof painter>, verbose: boolean): string {
  const loc = f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : '(metadata)';
  const out = [
    `  ${paint(f.severity.toUpperCase().padEnd(8), SEVERITY_STYLE[f.severity], 'bold')} ${paint(f.ruleId, 'bold')}  ${f.title}  ${paint(`[${f.category}]`, 'gray')}`,
    `           ${paint(loc, 'cyan')}`,
  ];
  if (f.snippet) out.push(`           ${paint('>', 'gray')} ${f.snippet}`);
  if (verbose) {
    out.push(wrap(f.description, '           '));
    out.push(wrap(`Fix: ${f.remediation}`, '           '));
  }
  return out.join('\n');
}

export function formatText(result: ScanResult, opts: TextOptions = {}): string {
  const paint = painter(Boolean(opts.color));
  const verbose = Boolean(opts.verbose);
  const lines: string[] = [];
  const t = result.target;
  lines.push(paint(`mcp-firewall v${result.version}`, 'bold'));
  lines.push(`Target   ${t.resolved}${t.ref ? ` @ ${t.ref}` : ''}${t.subdir ? ` /${t.subdir}` : ''}  ${paint(`(${t.type})`, 'gray')}`);
  lines.push(`Verdict  ${paint(`${VERDICT_MARK[result.verdict]} ${result.verdict}`, VERDICT_STYLE[result.verdict], 'bold')}  risk score ${result.score}/100  —  ${VERDICT_LINE[result.verdict]}`);
  const s = result.summary;
  const counts = (['critical', 'high', 'medium', 'low', 'info'] as Severity[]).filter((k) => s.bySeverity[k] > 0).map((k) => `${s.bySeverity[k]} ${k}`).join(', ');
  lines.push(`Scanned  ${s.filesScanned} file(s) in ${s.durationMs} ms  ·  ${s.findings} finding(s)${counts ? `: ${counts}` : ''}`);

  if (!result.contentVerified) lines.push(paint('Content  NOT VERIFIED: the code that would be installed was not analysed', 'yellow', 'bold'));

  const skipped = result.engines.filter((e) => e.status === 'skipped');
  if (verbose) {
    lines.push('', paint('Engines', 'bold'));
    for (const e of result.engines) {
      lines.push(`  ${e.engine.padEnd(17)} ${e.status === 'ran' ? `${e.findings} finding(s)` : paint(`skipped: ${e.reason}`, 'gray')}`);
    }
  } else if (skipped.length > 0) {
    lines.push(paint(`Skipped  ${skipped.map((e) => `${e.engine} (${e.reason})`).join('; ')}`, 'gray'));
  }

  const shown = result.findings.filter((f) => verbose || severityRank(f.severity) >= severityRank('low'));
  if (shown.length > 0) {
    lines.push('', paint('Findings', 'bold'));
    for (const f of shown) lines.push(formatFinding(f, paint, verbose), '');
    const hidden = result.findings.length - shown.length;
    if (hidden > 0) lines.push(paint(`  (${hidden} info-level finding(s) hidden; use --verbose)`, 'gray'), '');
  } else {
    lines.push('');
  }

  if (result.guidance) {
    lines.push(paint(result.verdict === 'BLOCK' ? 'Before this could be installed' : 'Conditions for use', 'bold'));
    lines.push(wrap(result.guidance.summary, '  '));
    result.guidance.steps.forEach((step, i) => lines.push(wrap(`${i + 1}. ${step}`, '  ').replace(/\n {2}/g, '\n     ')));
    lines.push('');
  }

  if (result.notes.length > 0) {
    lines.push(paint('Notes', 'bold'));
    for (const n of result.notes) lines.push(wrap(`- ${n}`, '  '));
    lines.push('');
  }
  if (verbose && (result.metadata.github || result.metadata.registry)) {
    lines.push(paint('Metadata', 'bold'));
    lines.push(JSON.stringify(result.metadata, null, 2).split('\n').map((l) => `  ${l}`).join('\n'), '');
  }
  if (result.verdict === 'SAFE') {
    lines.push(paint('Static analysis cannot prove safety. Review permissions before granting them.', 'gray'));
  }
  return lines.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd() + '\n';
}

/** Rule catalogue as a markdown table (used for the README). */
export function rulesMarkdown(): string {
  const rows = ALL_RULES.map((r) => `| \`${r.id}\` | ${r.category} | ${r.agentDocSeverity ? `${r.severity} (${r.agentDocSeverity} in agent docs)` : r.severity} | **${r.title}.** ${r.description.replace(/\|/g, '\\|')} |`);
  return ['| ID | Category | Severity | What it catches |', '| --- | --- | --- | --- |', ...rows].join('\n');
}

export function rulesText(): string {
  return ALL_RULES.map((r) => `${r.id.padEnd(7)} ${r.category.padEnd(17)} ${r.severity.padEnd(9)} ${r.title}`).join('\n');
}
