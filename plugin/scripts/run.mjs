#!/usr/bin/env node
/**
 * mcp-firewall plugin launcher (no dependencies).
 *
 * Finds the scanner and runs it in this process:
 *   1. $MCP_FIREWALL_BIN               path to a built dist/bin.js
 *   2. <repo>/dist/bin.js              when the plugin is used from a clone (claude --plugin-dir ./plugin)
 *   3. <plugin data>/runtime/...       installed once from scripts/source.json, then reused offline
 *
 * The one-time install runs `npm install` of the mcp-firewall repository itself. Install output
 * goes to stderr so it can never corrupt the MCP protocol on stdout.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const pluginRoot = process.env.CLAUDE_PLUGIN_ROOT || path.resolve(here, '..');
const dataDir = process.env.CLAUDE_PLUGIN_DATA || path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache'), 'mcp-firewall');
const args = process.argv.slice(2);

function source() {
  if (process.env.MCP_FIREWALL_SOURCE) return process.env.MCP_FIREWALL_SOURCE;
  return JSON.parse(readFileSync(path.join(pluginRoot, 'scripts', 'source.json'), 'utf8')).source;
}

function installed(spec) {
  const runtime = path.join(dataDir, 'runtime');
  const bin = path.join(runtime, 'node_modules', 'mcp-firewall', 'dist', 'bin.js');
  const marker = path.join(runtime, 'installed-source.txt');
  if (existsSync(bin) && existsSync(marker) && readFileSync(marker, 'utf8') === spec) return bin;
  mkdirSync(runtime, { recursive: true });
  process.stderr.write(`mcp-firewall: installing scanner from ${spec} (first run only)...\n`);
  const res = spawnSync('npm', ['install', '--prefix', runtime, '--no-audit', '--no-fund', '--loglevel=error', spec], {
    stdio: ['ignore', 2, 2],
    shell: process.platform === 'win32',
    timeout: 170_000,
  });
  if (res.status !== 0 || !existsSync(bin)) throw new Error(`could not install the scanner from ${spec} (npm exit ${res.status ?? res.signal}). Set MCP_FIREWALL_BIN to a built dist/bin.js to use a local copy.`);
  writeFileSync(marker, spec);
  return bin;
}

function resolveBin() {
  if (process.env.MCP_FIREWALL_BIN) return path.resolve(process.env.MCP_FIREWALL_BIN);
  const repoBin = path.resolve(pluginRoot, '..', 'dist', 'bin.js');
  if (existsSync(repoBin) && existsSync(path.resolve(pluginRoot, '..', 'package.json'))) return repoBin;
  return installed(source());
}

try {
  const bin = resolveBin();
  process.argv = [process.argv[0], bin, ...args];
  await import(pathToFileURL(bin).href);
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  if (args[0] === 'hook' && args[1] === 'session-start') {
    // Tell the user once per session; never block the session itself.
    process.stdout.write(`${JSON.stringify({ systemMessage: `mcp-firewall is not active: ${message}` })}\n`);
    process.exitCode = 0;
  } else {
    // Non-blocking hook error (exit 1): reported to the user, the tool call is not stopped.
    process.stderr.write(`mcp-firewall is not active: ${message}\n`);
    process.exitCode = 1;
  }
}
