import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { ALL_RULES, ENGINES } from '../src/engines/index.js';
import type { Category, Finding, Severity } from '../src/types.js';
import { assess, buildGuidance, sortFindings } from '../src/verdict.js';

let n = 0;
const f = (severity: Severity, category: Category = 'obfuscation', ruleId = `X-${++n}`): Finding => ({
  ruleId, category, severity, title: `Title ${ruleId}`, file: 'a.js', line: 1, snippet: 's', description: 'd', remediation: `fix ${ruleId}`,
});

describe('verdict and scoring', () => {
  it('no findings is SAFE with score 0', () => {
    assert.deepEqual(assess([]), { verdict: 'SAFE', score: 0 });
  });

  it('info and a few low findings stay SAFE', () => {
    assert.equal(assess([f('info'), f('info'), f('low'), f('low')]).verdict, 'SAFE');
  });

  it('many independent low findings add up to CAUTION', () => {
    assert.equal(assess([f('low'), f('low'), f('low'), f('low')]).verdict, 'CAUTION');
  });

  it('one medium finding is CAUTION', () => {
    assert.deepEqual(assess([f('medium')]), { verdict: 'CAUTION', score: 10 });
  });

  it('one high finding is CAUTION, two independent high findings BLOCK', () => {
    assert.deepEqual(assess([f('high')]), { verdict: 'CAUTION', score: 25 });
    assert.deepEqual(assess([f('high'), f('high')]), { verdict: 'BLOCK', score: 50 });
  });

  it('a single critical finding BLOCKs', () => {
    const { verdict, score } = assess([f('critical')]);
    assert.equal(verdict, 'BLOCK');
    assert.ok(score >= 50);
  });

  it('repeats of one rule have diminishing weight', () => {
    const repeated = Array.from({ length: 10 }, () => f('medium', 'obfuscation', 'SAME-1'));
    assert.deepEqual(assess(repeated), { verdict: 'CAUTION', score: 20 });
  });

  it('the score is clamped to 0..100 and matches the verdict band', () => {
    const many = Array.from({ length: 12 }, () => f('critical'));
    assert.equal(assess(many).score, 100);
    for (const set of [[f('low')], [f('medium'), f('low')], [f('high'), f('medium')], [f('critical'), f('high')]]) {
      const { verdict, score } = assess(set);
      if (verdict === 'SAFE') assert.ok(score < 10);
      if (verdict === 'CAUTION') assert.ok(score >= 10 && score < 50);
      if (verdict === 'BLOCK') assert.ok(score >= 50 && score <= 100);
    }
  });

  it('trust signals alone never BLOCK, even with a technical high finding short of the threshold', () => {
    const trust = Array.from({ length: 8 }, () => f('medium', 'trust-signals'));
    assert.equal(assess(trust).verdict, 'CAUTION');
    const mixed = assess([...trust, f('high')]);
    assert.equal(mixed.verdict, 'CAUTION');
    assert.ok(mixed.score < 50);
  });

  it('SAFE has no guidance; CAUTION and BLOCK list what to remove or verify', () => {
    assert.equal(buildGuidance('SAFE', []), null);
    const caution = buildGuidance('CAUTION', [f('medium', 'supply-chain', 'SC-001')]);
    assert.ok(caution);
    assert.match(caution.summary, /verified/);
    assert.match(caution.steps[0]!, /SC-001 .*\[a\.js:1\]: fix SC-001/);
    assert.match(caution.steps.at(-1)!, /--ignore-scripts/);
    const block = buildGuidance('BLOCK', [f('critical', 'exfiltration', 'EX-003'), f('info')]);
    assert.ok(block);
    assert.match(block.summary, /Do NOT install/);
    assert.equal(block.steps.filter((s) => s.startsWith('X-')).length, 0, 'info findings are not guidance items');
  });

  it('findings are sorted most severe first', () => {
    const sorted = sortFindings([f('low'), f('critical'), f('medium'), f('high'), f('info')]);
    assert.deepEqual(sorted.map((x) => x.severity), ['critical', 'high', 'medium', 'low', 'info']);
  });
});

describe('rule catalogue', () => {
  it('has six engines', () => {
    assert.deepEqual(ENGINES.map((e) => e.id), ['prompt-injection', 'obfuscation', 'supply-chain', 'exfiltration', 'sandbox-escape', 'trust-signals']);
  });

  it('rule ids are unique and well-formed, and every rule is fully described', () => {
    const seen = new Set<string>();
    for (const engine of ENGINES) {
      for (const rule of engine.rules) {
        assert.match(rule.id, /^(PI|OB|SC|EX|SE|TS)-\d{3}$/);
        assert.ok(!seen.has(rule.id), `duplicate ${rule.id}`);
        seen.add(rule.id);
        assert.equal(rule.category, engine.id, rule.id);
        assert.ok(rule.title.length > 3 && rule.description.length > 20 && rule.remediation.length > 20, rule.id);
        assert.ok(['info', 'low', 'medium', 'high', 'critical'].includes(rule.severity), rule.id);
      }
    }
    assert.equal(seen.size, ALL_RULES.length);
  });

  it('pattern rules never use the global or sticky flag (stateful regexes break line scanning)', () => {
    for (const rule of ALL_RULES) {
      for (const spec of rule.patterns ?? []) assert.ok(!spec.re.global && !spec.re.sticky, `${rule.id} ${spec.re}`);
    }
  });
});
