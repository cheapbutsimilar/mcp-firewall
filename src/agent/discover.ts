/**
 * Finds what is already installed for AI agents on this machine: skills, slash commands,
 * subagents, plugins and MCP servers (Claude Code, Claude Desktop, Cursor, VS Code, Codex).
 * Only paths and launch commands are read from config files; environment values, headers
 * and other secrets in those files are never read into the result.
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describeServer } from './commands.js';

export type ItemKind = 'skill' | 'commands' | 'agents' | 'plugin' | 'mcp-server';

export interface InstalledItem {
  kind: ItemKind;
  /** Display name, e.g. "pdf-tools" or "filesystem". */
  name: string;
  /** Where it was found, with the home directory shown as ~. */
  source: string;
  /** Target for scan(). */
  target?: string;
  /** Why it cannot be scanned. */
  unscannable?: string;
}

export interface DiscoverOptions {
  home?: string;
  /** Project directory (Claude Code's cwd). Project-scoped items are included when set. */
  projectDir?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
}

const tilde = (p: string, home: string): string => (p === home || p.startsWith(home + path.sep) ? `~${p.slice(home.length)}` : p);

function isDir(p: string): boolean {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
}

function readJson(file: string): unknown {
  try {
    return JSON.parse(readFileSync(file, 'utf8')) as unknown;
  } catch {
    return undefined;
  }
}

function subdirs(dir: string): string[] {
  try {
    return readdirSync(dir, { withFileTypes: true }).filter((d) => d.isDirectory() && !d.name.startsWith('.')).map((d) => path.join(dir, d.name)).sort();
  } catch {
    return [];
  }
}

type ServerMap = Record<string, { command?: string; args?: unknown; url?: string; type?: string }>;

function serverMap(value: unknown): ServerMap {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as ServerMap) : {};
}

function addServers(out: InstalledItem[], servers: ServerMap, source: string, cwd: string): void {
  for (const [name, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== 'object') continue;
    // Only command, args, url and type are used. env / headers can hold secrets and are ignored.
    const r = describeServer({ command: cfg.command, args: cfg.args, url: cfg.url, type: cfg.type }, cwd, name);
    out.push({ kind: 'mcp-server', name, source, target: r.target, unscannable: r.unscannable });
  }
}

/** Minimal reader for `[mcp_servers.<name>]` tables in Codex's config.toml. */
export function codexServers(toml: string): ServerMap {
  const out: ServerMap = {};
  const re = /^\[mcp_servers\.("?)([^\]"]+)\1\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(toml)) !== null) {
    const body = m[3] ?? '';
    const command = /^\s*command\s*=\s*"((?:[^"\\]|\\.)*)"/m.exec(body)?.[1];
    const url = /^\s*url\s*=\s*"((?:[^"\\]|\\.)*)"/m.exec(body)?.[1];
    const argsRaw = /^\s*args\s*=\s*\[([\s\S]*?)\]/m.exec(body)?.[1] ?? '';
    const args = [...argsRaw.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g)].map((a) => (a[1] ?? a[2] ?? '').replace(/\\(.)/g, '$1'));
    out[m[2]!] = { command: command?.replace(/\\(.)/g, '$1'), args, url };
  }
  return out;
}

function pluginDirs(pluginsRoot: string): string[] {
  const found = new Set<string>();
  const installed = readJson(path.join(pluginsRoot, 'installed_plugins.json'));
  // The record format is not a public contract: collect every "installPath" string it contains.
  const walk = (v: unknown, depth: number): void => {
    if (depth > 6 || !v || typeof v !== 'object') return;
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      if (k === 'installPath' && typeof val === 'string' && isDir(val)) found.add(path.resolve(val));
      else walk(val, depth + 1);
    }
  };
  walk(installed, 0);
  if (found.size === 0) {
    // Fallback: cache/<marketplace>/<plugin>/<version>/, newest version per plugin.
    for (const market of subdirs(path.join(pluginsRoot, 'cache'))) {
      for (const plugin of subdirs(market)) {
        const versions = subdirs(plugin).map((v) => ({ v, t: statSync(v).mtimeMs })).sort((a, b) => b.t - a.t);
        if (versions[0]) found.add(versions[0].v);
        else if (existsSync(path.join(plugin, '.claude-plugin'))) found.add(plugin);
      }
    }
  }
  return [...found].sort();
}

function desktopConfig(home: string, platform: NodeJS.Platform, env: NodeJS.ProcessEnv): string {
  if (platform === 'darwin') return path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json');
  if (platform === 'win32') return path.join(env.APPDATA ?? path.join(home, 'AppData', 'Roaming'), 'Claude', 'claude_desktop_config.json');
  return path.join(env.XDG_CONFIG_HOME ?? path.join(home, '.config'), 'Claude', 'claude_desktop_config.json');
}

function managedMcp(platform: NodeJS.Platform): string {
  if (platform === 'darwin') return '/Library/Application Support/ClaudeCode/managed-mcp.json';
  if (platform === 'win32') return 'C:\\Program Files\\ClaudeCode\\managed-mcp.json';
  return '/etc/claude-code/managed-mcp.json';
}

export function discoverInstalled(opts: DiscoverOptions = {}): InstalledItem[] {
  const home = opts.home ?? os.homedir();
  const platform = opts.platform ?? process.platform;
  const env = opts.env ?? process.env;
  const project = opts.projectDir ? path.resolve(opts.projectDir) : undefined;
  const out: InstalledItem[] = [];
  const show = (p: string): string => tilde(p, home);

  // Skills, slash commands and subagents (user scope, then project scope).
  const claudeDirs = [path.join(home, '.claude'), ...(project && project !== home ? [path.join(project, '.claude')] : [])];
  for (const base of claudeDirs) {
    for (const skill of subdirs(path.join(base, 'skills'))) {
      out.push({ kind: 'skill', name: path.basename(skill), source: show(skill), target: skill });
    }
    for (const kind of ['commands', 'agents'] as const) {
      const dir = path.join(base, kind);
      if (isDir(dir)) out.push({ kind, name: show(dir), source: show(dir), target: dir });
    }
  }

  // Plugins, plus the MCP servers they declare.
  const pluginsRoot = env.CLAUDE_CODE_PLUGIN_CACHE_DIR ?? path.join(home, '.claude', 'plugins');
  for (const dir of pluginDirs(pluginsRoot)) {
    const manifest = readJson(path.join(dir, '.claude-plugin', 'plugin.json')) as { name?: string; mcpServers?: unknown } | undefined;
    const name = typeof manifest?.name === 'string' ? manifest.name : path.basename(path.dirname(dir));
    out.push({ kind: 'plugin', name, source: show(dir), target: dir });
    const mcp = readJson(path.join(dir, '.mcp.json')) as { mcpServers?: unknown } | undefined;
    const servers = { ...serverMap(mcp?.mcpServers ?? mcp), ...serverMap(manifest?.mcpServers) };
    // ${CLAUDE_PLUGIN_ROOT} in a plugin's server definition points at the plugin itself.
    for (const cfg of Object.values(servers)) {
      if (cfg && Array.isArray(cfg.args)) cfg.args = cfg.args.map((a) => String(a).replace(/\$\{CLAUDE_PLUGIN_ROOT\}/g, dir));
      if (cfg && typeof cfg.command === 'string') cfg.command = cfg.command.replace(/\$\{CLAUDE_PLUGIN_ROOT\}/g, dir);
    }
    addServers(out, servers, `plugin ${name}`, dir);
  }

  // MCP server configurations.
  const claudeJson = readJson(path.join(home, '.claude.json')) as { mcpServers?: unknown; projects?: Record<string, { mcpServers?: unknown }> } | undefined;
  addServers(out, serverMap(claudeJson?.mcpServers), '~/.claude.json (user)', home);
  if (project) {
    addServers(out, serverMap(claudeJson?.projects?.[project]?.mcpServers), `~/.claude.json (local: ${show(project)})`, project);
    const projectMcp = readJson(path.join(project, '.mcp.json')) as { mcpServers?: unknown } | undefined;
    addServers(out, serverMap(projectMcp?.mcpServers), show(path.join(project, '.mcp.json')), project);
    const cursorProject = readJson(path.join(project, '.cursor', 'mcp.json')) as { mcpServers?: unknown } | undefined;
    addServers(out, serverMap(cursorProject?.mcpServers), show(path.join(project, '.cursor', 'mcp.json')), project);
    const vscode = readJson(path.join(project, '.vscode', 'mcp.json')) as { servers?: unknown } | undefined;
    addServers(out, serverMap(vscode?.servers), show(path.join(project, '.vscode', 'mcp.json')), project);
  }
  for (const file of [managedMcp(platform), desktopConfig(home, platform, env), path.join(home, '.cursor', 'mcp.json')]) {
    const cfg = readJson(file) as { mcpServers?: unknown; managedMcpServers?: unknown } | undefined;
    addServers(out, serverMap(cfg?.mcpServers ?? cfg?.managedMcpServers), show(file), home);
  }
  try {
    addServers(out, codexServers(readFileSync(path.join(env.CODEX_HOME ?? path.join(home, '.codex'), 'config.toml'), 'utf8')), '~/.codex/config.toml', home);
  } catch {
    // no Codex config
  }

  // The same package configured in several places is scanned once but listed under each.
  return out;
}
