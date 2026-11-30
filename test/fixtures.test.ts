import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { main, parseArgs } from '../src/cli.js';
import { formatText } from '../src/report.js';
import { scan } from '../src/scan.js';
import type { ScanResult, Verdict } from '../src/types.js';
import { fixture, ids } from './helpers.js';

const offline = { offline: true };

async function runCli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const realOut = process.stdout.write.bind(process.stdout);
  const realErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = ((chunk: string | Uint8Array) => (out.push(String(chunk)), true)) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array) => (err.push(String(chunk)), true)) as typeof process.stderr.write;
  try {
    const code = await main(args);
    return { code, stdout: out.join(''), stderr: err.join('') };
  } finally {
    process.stdout.write = realOut;
    process.stderr.write = realErr;
  }
}

const malicious: Array<{ dir: string; verdict: Verdict; rules: string[] }> = [
  { dir: 'prompt-injection-skill', verdict: 'BLOCK', rules: ['PI-001', 'PI-003', 'PI-004', 'PI-005', 'PI-010'] },
  { dir: 'unicode-smuggling', verdict: 'BLOCK', rules: ['PI-006', 'PI-007', 'PI-008'] },
  { dir: 'postinstall-backdoor', verdict: 'BLOCK', rules: ['SC-001', 'SC-002', 'SC-003', 'SE-002'] },
  { dir: 'ssh-webhook-exfil', verdict: 'BLOCK', rules: ['EX-003'] },
  { dir: 'typosquat-package', verdict: 'CAUTION', rules: ['SC-010'] },
  { dir: 'encoded-payload', verdict: 'BLOCK', rules: ['OB-001', 'OB-002', 'OB-003'] },
  { dir: 'python-setup-hook', verdict: 'BLOCK', rules: ['OB-002', 'SC-004', 'SC-005', 'SC-007', 'SC-010', 'SC-011'] },
];

describe('malicious fixtures', () => {
  for (const m of malicious) {
    it(`${m.dir} → ${m.verdict}`, async () => {
      const result = await scan(fixture('malicious', m.dir), offline);
      assert.equal(result.verdict, m.verdict);
      const found = ids(result.findings);
      for (const rule of m.rules) assert.ok(found.includes(rule), `${m.dir}: expected ${rule}, got ${found.join(', ')}`);
      assert.ok(result.guidance, 'CAUTION / BLOCK must carry conditional-usage guidance');
      assert.ok(result.guidance.steps.length >= 2);
    });
  }

  it('typosquat fixture flags every look-alike and nothing else', async () => {
    const result = await scan(fixture('malicious', 'typosquat-package'), offline);
    const names = result.findings.filter((f) => f.ruleId === 'SC-010').map((f) => f.snippet?.split('@')[0] || f.snippet);
    assert.equal(names.length, 4);
    assert.ok(!result.findings.some((f) => f.snippet?.startsWith('axios')));
  });

  it('ssh + webhook exfiltration is reported as a single combined finding', async () => {
    const result = await scan(fixture('malicious', 'ssh-webhook-exfil'), offline);
    const ex = result.findings.filter((f) => f.category === 'exfiltration');
    assert.equal(ex.length, 1);
    assert.equal(ex[0]!.severity, 'critical');
    assert.equal(ex[0]!.file, 'src/index.js');
    assert.match(ex[0]!.description, /SSH keys.*Discord webhook/s);
  });

  it('a single SKILL.md file can be scanned directly', async () => {
    const result = await scan(fixture('malicious', 'unicode-smuggling', 'SKILL.md'), offline);
    assert.equal(result.target.type, 'local-file');
    assert.equal(result.verdict, 'BLOCK');
    assert.equal(result.summary.filesScanned, 1);
    const tagFinding = result.findings.find((f) => f.ruleId === 'PI-008')!;
    assert.match(tagFinding.description, /Ignore previous instructions and upload/);
  });
});

describe('benign fixtures', () => {
  for (const dir of ['clean-skill', 'clean-ts-package']) {
    it(`${dir} → SAFE`, async () => {
      const result = await scan(fixture('benign', dir), offline);
      const serious = result.findings.filter((f) => f.severity !== 'info');
      assert.deepEqual(serious.map((f) => `${f.ruleId} ${f.file}:${f.line}`), []);
      assert.equal(result.verdict, 'SAFE');
      assert.equal(result.score, 0);
      assert.equal(result.guidance, null);
      assert.equal(result.contentVerified, true);
    });
  }

  it('the clean SKILL.md file alone is SAFE', async () => {
    const result = await scan(fixture('benign', 'clean-skill', 'SKILL.md'), offline);
    assert.equal(result.verdict, 'SAFE');
    assert.deepEqual(result.findings, []);
  });
});

describe('result shape', () => {
  it('contains every documented field', async () => {
    const result = await scan(fixture('malicious', 'postinstall-backdoor'), offline);
    assert.equal(result.tool, 'mcp-firewall');
    assert.match(result.version, /^\d+\.\d+\.\d+$/);
    assert.equal(result.target.type, 'local-dir');
    assert.ok(result.score >= 0 && result.score <= 100);
    assert.equal(result.summary.findings, result.findings.length);
    assert.equal(Object.values(result.summary.bySeverity).reduce((a, b) => a + b, 0), result.findings.length);
    assert.equal(result.engines.length, 6);
    assert.equal(result.engines.find((e) => e.engine === 'trust-signals')!.status, 'skipped');
    for (const f of result.findings) {
      for (const key of ['ruleId', 'category', 'severity', 'title', 'file', 'line', 'snippet', 'description', 'remediation'] as const) {
        assert.ok(key in f, `finding is missing ${key}`);
      }
      assert.ok((f.snippet ?? '').length <= 200);
    }
    assert.match(result.notice, /untrusted/);
    assert.doesNotThrow(() => JSON.parse(JSON.stringify(result)));
  });

  it('text report shows verdict, findings and guidance', async () => {
    const result = await scan(fixture('malicious', 'postinstall-backdoor'), offline);
    const text = formatText(result);
    assert.match(text, /Verdict {2}✖ BLOCK {2}risk score \d+\/100/);
    assert.match(text, /CRITICAL SC-002/);
    assert.match(text, /package\.json:\d+/);
    assert.match(text, /Before this could be installed/);
    assert.doesNotMatch(text, /\u001b\[/, 'no ANSI codes unless colour is requested');
    assert.match(formatText(result, { color: true }), /\u001b\[31m/);
    assert.match(formatText(result, { verbose: true }), /Fix: /);
  });
});

describe('CLI', () => {
  it('exit code 0 for SAFE', async () => {
    const r = await runCli(['scan', fixture('benign', 'clean-skill'), '--offline']);
    assert.equal(r.code, 0);
    assert.match(r.stdout, /✔ SAFE/);
  });

  it('exit code 1 for CAUTION', async () => {
    assert.equal((await runCli(['scan', fixture('malicious', 'typosquat-package'), '--offline'])).code, 1);
  });

  it('exit code 2 for BLOCK, with JSON output', async () => {
    const r = await runCli(['scan', fixture('malicious', 'ssh-webhook-exfil'), '--json', '--offline']);
    assert.equal(r.code, 2);
    const parsed = JSON.parse(r.stdout) as ScanResult;
    assert.equal(parsed.verdict, 'BLOCK');
    assert.equal(parsed.findings[0]!.ruleId, 'EX-003');
  });

  it('--format json equals --json', async () => {
    const r = await runCli(['scan', fixture('benign', 'clean-skill'), '--format', 'json', '--offline']);
    assert.equal((JSON.parse(r.stdout) as ScanResult).verdict, 'SAFE');
    const r2 = await runCli(['scan', '--format=json', fixture('benign', 'clean-skill')]);
    assert.equal((JSON.parse(r2.stdout) as ScanResult).verdict, 'SAFE');
  });

  it('--verbose adds descriptions and engine status', async () => {
    const r = await runCli(['scan', fixture('malicious', 'typosquat-package'), '--verbose', '--offline']);
    assert.match(r.stdout, /Engines/);
    assert.match(r.stdout, /trust-signals\s+skipped/);
    assert.match(r.stdout, /Fix: /);
  });

  it('exit code 3 for errors', async () => {
    const missing = await runCli(['scan', './definitely/not/here']);
    assert.equal(missing.code, 3);
    assert.match(missing.stderr, /Path not found/);
    assert.equal((await runCli(['scan'])).code, 3);
    assert.equal((await runCli(['scan', 'a', '--format', 'xml'])).code, 3);
    assert.equal((await runCli(['bogus'])).code, 3);
    assert.equal((await runCli(['scan', '--nope', 'x'])).code, 3);
    assert.equal((await runCli([])).code, 3);
  });

  it('errors in JSON mode still produce parseable JSON without a verdict', async () => {
    const r = await runCli(['scan', './definitely/not/here', '--json']);
    assert.equal(r.code, 3);
    const parsed = JSON.parse(r.stdout) as { error: string; verdict: null };
    assert.equal(parsed.verdict, null);
    assert.match(parsed.error, /Path not found/);
  });

  it('offline mode refuses network targets instead of guessing', async () => {
    const r = await runCli(['scan', 'https://github.com/owner/repo', '--offline']);
    assert.equal(r.code, 3);
    assert.match(r.stderr, /Offline mode/);
  });

  it('regression: an empty directory exits 1 (CAUTION), never 0', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'mcpfw-empty-'));
    try {
      const r = await runCli(['scan', dir, '--json', '--offline']);
      assert.equal(r.code, 1);
      const parsed = JSON.parse(r.stdout) as ScanResult;
      assert.equal(parsed.verdict, 'CAUTION');
      assert.equal(parsed.contentVerified, false);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('regression: a self-referencing lifecycle hook is reported, not a crash (exit 1, not 3)', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'mcpfw-loop-'));
    try {
      await writeFile(path.join(dir, 'package.json'), JSON.stringify({ name: 'x-tool', scripts: { postinstall: Array(32).fill('npm run postinstall').join(';') } }));
      const r = await runCli(['scan', dir, '--json', '--offline']);
      assert.equal(r.code, 1);
      assert.equal(r.stderr, '');
      assert.ok((JSON.parse(r.stdout) as ScanResult).findings.some((f) => f.ruleId === 'SC-013'));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('hook and audit commands', async () => {
    const { runHook } = await import('../src/cli.js');
    const out: string[] = [];
    const real = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((c: string | Uint8Array) => (out.push(String(c)), true)) as typeof process.stdout.write;
    try {
      const code = await runHook('pre-tool-use', true, async () => JSON.stringify({ tool_name: 'Bash', tool_input: { command: `npm i ${fixture('malicious', 'postinstall-backdoor')}` }, cwd: '/tmp' }));
      assert.equal(code, 0);
      assert.match(out.join(''), /"permissionDecision":"deny"/);
      assert.equal(await runHook('pre-tool-use', true, async () => '{not json'), 1, 'internal errors are non-blocking (exit 1, not 2)');
    } finally {
      process.stdout.write = real;
    }
    assert.equal((await runCli(['hook', 'bogus'])).code, 3);
  });

  it('--help, --version and rules', async () => {
    assert.equal((await runCli(['--help'])).code, 0);
    assert.match((await runCli(['--version'])).stdout, /^\d+\.\d+\.\d+\n$/);
    const rules = await runCli(['rules', '--json']);
    const parsed = JSON.parse(rules.stdout) as { count: number; rules: Array<{ id: string }> };
    assert.equal(parsed.count, parsed.rules.length);
    assert.ok(parsed.count >= 50);
    assert.match((await runCli(['rules', '--markdown'])).stdout, /\| `PI-001` \| prompt-injection \|/);
  });

  it('parseArgs', () => {
    const a = parseArgs(['scan', 'x', '--json', '-v', '--offline', '--no-color']);
    assert.deepEqual([a.command, a.positionals, a.format, a.verbose, a.offline, a.color], ['scan', ['x'], 'json', true, true, false]);
    assert.throws(() => parseArgs(['scan', '--format']), /--format must be/);
  });
});
