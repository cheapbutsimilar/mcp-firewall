import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createServer } from '../src/mcp-server.js';
import type { ScanResult } from '../src/types.js';
import { fixture } from './helpers.js';

type ToolResult = { isError?: boolean; content: Array<{ type: string; text: string }>; structuredContent?: unknown };

describe('MCP server', () => {
  const client = new Client({ name: 'test-client', version: '0.0.0' });
  const server = createServer({ offline: true });

  before(async () => {
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  });
  after(async () => {
    await client.close();
    await server.close();
  });

  const call = async (args: Record<string, unknown>, name = 'scan_target'): Promise<ToolResult> =>
    (await client.callTool({ name, arguments: args })) as ToolResult;

  it('advertises exactly one tool: scan_target', async () => {
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((t) => t.name), ['scan_target']);
    const tool = tools[0]!;
    assert.deepEqual(tool.inputSchema.required, ['target']);
    assert.deepEqual(Object.keys(tool.inputSchema.properties ?? {}).sort(), ['format', 'target']);
    assert.match(tool.description ?? '', /never executed/);
    assert.equal(tool.annotations?.readOnlyHint, true);
  });

  it('returns the structured JSON verdict (same shape as the CLI)', async () => {
    const res = await call({ target: fixture('malicious', 'ssh-webhook-exfil') });
    assert.notEqual(res.isError, true);
    const parsed = JSON.parse(res.content[0]!.text) as ScanResult;
    assert.equal(parsed.verdict, 'BLOCK');
    assert.equal(parsed.findings[0]!.ruleId, 'EX-003');
    assert.ok(parsed.guidance);
    assert.match(parsed.notice, /untrusted/);
    assert.deepEqual(res.structuredContent, parsed);
  });

  it('returns SAFE for a clean skill', async () => {
    const res = await call({ target: fixture('benign', 'clean-skill', 'SKILL.md'), format: 'json' });
    assert.equal((JSON.parse(res.content[0]!.text) as ScanResult).verdict, 'SAFE');
  });

  it('supports format: "text"', async () => {
    const res = await call({ target: fixture('malicious', 'typosquat-package'), format: 'text' });
    assert.match(res.content[0]!.text, /Verdict {2}▲ CAUTION/);
    assert.match(res.content[0]!.text, /Conditions for use/);
  });

  it('regression: a target with nothing to scan comes back as CAUTION with contentVerified false', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'mcpfw-mcp-empty-'));
    try {
      const res = await call({ target: dir });
      const parsed = JSON.parse(res.content[0]!.text) as ScanResult;
      assert.equal(parsed.verdict, 'CAUTION');
      assert.equal(parsed.contentVerified, false);
      assert.match(parsed.guidance!.steps[0]!, /CONTENT NOT VERIFIED/);
      const text = await call({ target: dir, format: 'text' });
      assert.match(text.content[0]!.text, /Content {2}NOT VERIFIED/);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('regression: a recursive lifecycle hook is a finding, not a tool error', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'mcpfw-mcp-loop-'));
    try {
      await writeFile(path.join(dir, 'package.json'), JSON.stringify({ name: 'x-tool', scripts: { postinstall: Array(32).fill('npm run postinstall').join(';') } }));
      const res = await call({ target: dir });
      assert.notEqual(res.isError, true);
      assert.ok((JSON.parse(res.content[0]!.text) as ScanResult).findings.some((f) => f.ruleId === 'SC-013'));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('fails closed: errors are flagged and never look like a verdict', async () => {
    const missing = await call({ target: './no/such/path' });
    assert.equal(missing.isError, true);
    assert.match(missing.content[0]!.text, /NOT verified/);
    assert.equal((await call({})).isError, true);
    assert.equal((await call({ target: 'x' }, 'other_tool')).isError, true);
    const net = await call({ target: 'https://github.com/owner/repo' });
    assert.equal(net.isError, true);
    assert.match(net.content[0]!.text, /Offline mode/);
  });
});
