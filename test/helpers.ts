import assert from 'node:assert/strict';
import path from 'node:path';
import { makeFile } from '../src/files.js';
import { analyze, type AnalysisInput } from '../src/scan.js';
import type { Engine, Finding, Severity } from '../src/types.js';

/** Tests are compiled to .test-dist/, so fixtures are addressed from the project root. */
export const FIXTURES = path.resolve(process.cwd(), 'test', 'fixtures');
export const fixture = (...parts: string[]): string => path.join(FIXTURES, ...parts);

export type Files = Record<string, string | Buffer>;

/** Runs every engine over in-memory files. */
export function scanFiles(files: Files, extra: Partial<AnalysisInput> = {}): Finding[] {
  return analyze({ files: Object.entries(files).map(([p, c]) => makeFile(p, c)), ...extra }).findings;
}

export const ids = (findings: Finding[]): string[] => [...new Set(findings.map((f) => f.ruleId))].sort();

export function find(findings: Finding[], ruleId: string): Finding {
  const f = findings.find((x) => x.ruleId === ruleId);
  assert.ok(f, `expected rule ${ruleId}, got [${ids(findings).join(', ')}]`);
  return f;
}

export interface RuleCase {
  rule: string;
  name: string;
  files: Files;
  severity?: Severity;
  /** Substring expected in the finding description or snippet. */
  includes?: string;
}

export interface CleanCase {
  name: string;
  files: Files;
  /** Rules that must NOT fire. Defaults to every rule of the engine. */
  not?: string[];
}

/** Asserts that every rule of an engine has at least one positive case. */
export function assertFullCoverage(engine: Engine, cases: RuleCase[]): void {
  const covered = new Set(cases.map((c) => c.rule));
  const missing = engine.rules.map((r) => r.id).filter((id) => !covered.has(id));
  assert.deepEqual(missing, [], `rules without a positive test case: ${missing.join(', ')}`);
}

export function checkCase(c: RuleCase): void {
  const findings = scanFiles(c.files);
  const hit = find(findings, c.rule);
  if (c.severity) {
    const severities = findings.filter((f) => f.ruleId === c.rule).map((f) => f.severity);
    assert.ok(severities.includes(c.severity), `${c.rule}: expected severity ${c.severity}, got ${severities.join(', ')}`);
  }
  if (c.includes) {
    const haystack = findings.filter((f) => f.ruleId === c.rule).map((f) => `${f.description} ${f.snippet ?? ''}`).join('\n');
    assert.ok(haystack.includes(c.includes), `${c.rule}: expected "${c.includes}" in:\n${haystack}`);
  }
  assert.ok(hit.remediation.length > 0);
}

export function checkClean(engine: Engine, c: CleanCase): void {
  const banned = new Set(c.not ?? engine.rules.map((r) => r.id));
  const hits = scanFiles(c.files).filter((f) => banned.has(f.ruleId));
  assert.deepEqual(hits.map((f) => `${f.ruleId} ${f.file}:${f.line} ${f.snippet}`), []);
}
