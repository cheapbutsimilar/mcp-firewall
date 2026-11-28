import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { engine } from '../src/engines/trust-signals.js';
import { analyze } from '../src/scan.js';
import type { GitHubMeta, RegistryMeta, Severity } from '../src/types.js';
import { assess } from '../src/verdict.js';
import { ids } from './helpers.js';

const now = new Date('2026-06-01T00:00:00Z');
const daysAgo = (n: number): string => new Date(now.getTime() - n * 86_400_000).toISOString();

const healthyRepo: GitHubMeta = {
  fullName: 'acme/tool', createdAt: daysAgo(900), pushedAt: daysAgo(3), stars: 1200, forks: 80, isFork: false,
  archived: false, disabled: false, license: 'MIT', commitCount: 640, ownerCreatedAt: daysAgo(3000),
};
const healthyPackage: RegistryMeta = {
  registry: 'npm', name: 'acme-tool', version: '4.2.0', createdAt: daysAgo(1500), latestPublishedAt: daysAgo(40),
  versionCount: 57, maintainers: ['alice', 'bob'], repository: 'https://github.com/acme/tool', deprecated: null,
};

const gh = (patch: Partial<GitHubMeta>) => analyze({ files: [], github: { ...healthyRepo, ...patch }, now }).findings;
const reg = (patch: Partial<RegistryMeta>) => analyze({ files: [], registry: { ...healthyPackage, ...patch }, now }).findings;

const cases: Array<{ rule: string; name: string; findings: () => ReturnType<typeof gh>; severity: Severity }> = [
  { rule: 'TS-001', name: 'repo created 3 days ago', findings: () => gh({ createdAt: daysAgo(3) }), severity: 'medium' },
  { rule: 'TS-001', name: 'repo created 40 days ago', findings: () => gh({ createdAt: daysAgo(40) }), severity: 'low' },
  { rule: 'TS-002', name: 'no stars', findings: () => gh({ stars: 0 }), severity: 'low' },
  { rule: 'TS-003', name: 'two commits', findings: () => gh({ commitCount: 2 }), severity: 'low' },
  { rule: 'TS-004', name: 'no license', findings: () => gh({ license: null }), severity: 'low' },
  { rule: 'TS-005', name: 'archived', findings: () => gh({ archived: true }), severity: 'medium' },
  { rule: 'TS-006', name: 'fork', findings: () => gh({ isFork: true }), severity: 'low' },
  { rule: 'TS-007', name: 'owner account 5 days old', findings: () => gh({ ownerCreatedAt: daysAgo(5) }), severity: 'medium' },
  { rule: 'TS-008', name: 'no push for three years', findings: () => gh({ pushedAt: daysAgo(1100) }), severity: 'low' },
  { rule: 'TS-101', name: 'package published 2 days ago', findings: () => reg({ createdAt: daysAgo(2), latestPublishedAt: daysAgo(2) }), severity: 'medium' },
  { rule: 'TS-102', name: 'release 10 hours old', findings: () => reg({ latestPublishedAt: daysAgo(10 / 24) }), severity: 'low' },
  { rule: 'TS-103', name: 'single version', findings: () => reg({ versionCount: 1 }), severity: 'low' },
  { rule: 'TS-104', name: 'no repository', findings: () => reg({ repository: null }), severity: 'low' },
  { rule: 'TS-105', name: 'deprecated', findings: () => reg({ deprecated: 'use something else' }), severity: 'medium' },
  { rule: 'TS-105', name: 'yanked', findings: () => reg({ registry: 'pypi', yanked: true }), severity: 'medium' },
  { rule: 'TS-106', name: 'single maintainer is informational', findings: () => reg({ maintainers: ['alice'] }), severity: 'info' },
];

describe('trust-signals engine', () => {
  it('has a positive case for every rule', () => {
    const covered = new Set(cases.map((c) => c.rule));
    assert.deepEqual(engine.rules.map((r) => r.id).filter((id) => !covered.has(id)), []);
  });

  for (const c of cases) {
    it(`${c.rule}: ${c.name}`, () => {
      const findings = c.findings();
      assert.deepEqual(ids(findings), [c.rule]);
      assert.equal(findings[0]!.severity, c.severity);
      assert.equal(findings[0]!.category, 'trust-signals');
      assert.equal(findings[0]!.file, null);
    });
  }

  it('a healthy repository and package produce no findings', () => {
    assert.deepEqual(gh({}), []);
    assert.deepEqual(reg({}), []);
  });

  it('is skipped gracefully without metadata (local / offline scans)', () => {
    const { engines, findings } = analyze({ files: [], now });
    const status = engines.find((e) => e.engine === 'trust-signals')!;
    assert.equal(status.status, 'skipped');
    assert.match(status.reason ?? '', /local or offline/);
    assert.deepEqual(findings, []);
  });

  it('missing fields never produce findings', () => {
    assert.deepEqual(analyze({ files: [], github: { fullName: 'a/b' }, now }).findings, []);
    assert.deepEqual(analyze({ files: [], registry: { registry: 'pypi', name: 'x' }, now }).findings, []);
  });

  it('no trust rule is rated above medium', () => {
    for (const rule of engine.rules) assert.ok(['info', 'low', 'medium'].includes(rule.severity), rule.id);
  });

  it('the worst possible trust profile raises CAUTION, never BLOCK', () => {
    const findings = gh({ createdAt: daysAgo(1), stars: 0, commitCount: 1, license: null, archived: true, isFork: true, ownerCreatedAt: daysAgo(1), pushedAt: daysAgo(1) });
    assert.ok(findings.length >= 6);
    const { verdict, score } = assess(findings);
    assert.equal(verdict, 'CAUTION');
    assert.ok(score < 50);
  });
});
