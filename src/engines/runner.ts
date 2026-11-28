/** Generic, data-driven rule runner used by every engine. */
import { isText } from '../files.js';
import type { Engine, Finding, Match, Rule, ScanContext, ScanFile } from '../types.js';
import { snippetAround } from '../util/text.js';

const DEFAULT_MAX_PER_FILE = 3;

export function toFinding(rule: Rule, match: Match, file?: ScanFile): Finding {
  let severity = match.severity ?? rule.severity;
  if (!match.severity && rule.agentDocSeverity && file?.isAgentDoc) severity = rule.agentDocSeverity;
  return {
    ruleId: rule.id,
    category: rule.category,
    severity,
    title: rule.title,
    file: match.file ?? file?.path ?? null,
    line: match.line ?? null,
    snippet: match.snippet ?? null,
    description: match.detail ? `${rule.description} ${match.detail}` : rule.description,
    remediation: rule.remediation,
  };
}

function runPatterns(rule: Rule, file: ScanFile): Match[] {
  const out: Match[] = [];
  const max = rule.maxPerFile ?? DEFAULT_MAX_PER_FILE;
  const seenLines = new Set<number>();
  for (let i = 0; i < file.lines.length && out.length < max; i++) {
    const line = file.lines[i]!;
    if (line.length === 0) continue;
    for (const spec of rule.patterns!) {
      const m = spec.re.exec(line);
      spec.re.lastIndex = 0;
      if (!m) continue;
      if (seenLines.has(i)) break;
      seenLines.add(i);
      out.push({
        line: i + 1,
        snippet: snippetAround(line, m.index, m[0].length),
        severity: spec.severity,
        detail: spec.label ? `Matched: ${spec.label}.` : undefined,
      });
      break;
    }
  }
  return out;
}

/** Runs one rule against one file. */
export function runRuleOnFile(rule: Rule, file: ScanFile, ctx: ScanContext): Finding[] {
  if (rule.applies ? !rule.applies(file) : !isText(file)) return [];
  const matches: Match[] = [];
  if (rule.patterns) matches.push(...runPatterns(rule, file));
  if (rule.check) matches.push(...rule.check(file, ctx).slice(0, rule.maxPerFile ?? DEFAULT_MAX_PER_FILE));
  return matches.map((m) => toFinding(rule, m, file));
}

export function runRules(rules: Rule[], ctx: ScanContext): Finding[] {
  const findings: Finding[] = [];
  for (const rule of rules) {
    if (rule.patterns || rule.check) {
      for (const file of ctx.files) findings.push(...runRuleOnFile(rule, file, ctx));
    }
    if (rule.checkProject) {
      const byPath = new Map(ctx.files.map((f) => [f.path, f]));
      for (const m of rule.checkProject(ctx)) findings.push(toFinding(rule, m, m.file ? byPath.get(m.file) : undefined));
    }
  }
  return findings;
}

export function runEngine(engine: Engine, ctx: ScanContext): Finding[] {
  return engine.run ? engine.run(ctx) : runRules(engine.rules, ctx);
}
