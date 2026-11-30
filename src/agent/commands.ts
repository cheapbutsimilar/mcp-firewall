/**
 * Finds what a shell command is about to install or run from a third party.
 * Returns scan targets; the command text itself is analysed separately.
 */
import { resolveLaunch, specToTarget } from './launch.js';
import { splitCommands, tokenize } from './shell.js';

export interface InstallIntent {
  /** Target for scan(). */
  target?: string;
  /** Why the thing cannot be scanned. */
  unscannable?: string;
  /** Human-readable description, e.g. "npm install left-pad". */
  action: string;
}

const NPM_INSTALL = new Set(['install', 'i', 'add', 'isntall', 'in', 'ins', 'inst', 'insta', 'instal']);
const NPM_VALUE_FLAGS = new Set(['--registry', '--prefix', '-C', '--dir', '--filter', '--tag', '--cache', '--workspace', '-w']);
const PIP_VALUE_FLAGS = new Set(['-i', '--index-url', '--extra-index-url', '-f', '--find-links', '-t', '--target', '--prefix', '--root', '-c', '--constraint', '--python', '-p', '--trusted-host', '--platform', '--python-version', '--implementation', '--abi', '--src', '--upgrade-strategy', '--progress-bar', '--group', '--extra', '--index']);

function positionals(args: string[], valueFlags: Set<string>): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (valueFlags.has(a)) {
      i++;
      continue;
    }
    if (a.startsWith('-')) continue;
    out.push(a);
  }
  return out;
}

function npmInstall(tool: string, args: string[], cwd: string, out: InstallIntent[]): void {
  for (const spec of positionals(args, NPM_VALUE_FLAGS)) {
    const target = specToTarget(spec, 'npm', cwd);
    out.push(target ? { target, action: `${tool} install ${spec}` } : { unscannable: `cannot resolve "${spec}"`, action: `${tool} install ${spec}` });
  }
}

function pipInstall(tool: string, args: string[], cwd: string, out: InstallIntent[]): void {
  for (let i = 0; i < args.length; i++) {
    // -r requirements.txt / -e path: local files the user controls; the editable path is scanned.
    if (args[i] === '-r' || args[i] === '--requirement') {
      i++;
      continue;
    }
    if (args[i] === '-e' || args[i] === '--editable') {
      const spec = args[++i];
      if (spec === '.' || spec === './') continue; // the current project, written by the user
      const target = spec ? specToTarget(spec, 'pypi', cwd) : undefined;
      if (target && !target.startsWith('pypi:')) out.push({ target, action: `${tool} install -e ${spec}` });
      continue;
    }
  }
  const cleaned: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (['-r', '--requirement', '-e', '--editable'].includes(args[i]!)) {
      i++;
      continue;
    }
    cleaned.push(args[i]!);
  }
  for (const spec of positionals(cleaned, PIP_VALUE_FLAGS)) {
    if (spec === '.' || spec === './') continue; // installing the current project
    const target = specToTarget(spec, 'pypi', cwd);
    out.push(target ? { target, action: `${tool} install ${spec}` } : { unscannable: `cannot resolve "${spec}"`, action: `${tool} install ${spec}` });
  }
}

/** Extracts install / run-from-registry intents from one shell command line. */
export function installIntents(commandLine: string, cwd: string): InstallIntent[] {
  const out: InstallIntent[] = [];
  for (const simple of splitCommands(commandLine)) {
    const t = tokenize(simple);
    if (t.length === 0) continue;
    const [cmd, ...args] = t as [string, ...string[]];
    const tool = cmd.replace(/^.*[\\/]/, '').toLowerCase();

    if ((tool === 'npm' || tool === 'pnpm' || tool === 'bun' || tool === 'cnpm') && NPM_INSTALL.has(args[0] ?? '')) {
      npmInstall(tool, args.slice(1), cwd, out);
    } else if (tool === 'yarn' && (args[0] === 'add' || (args[0] === 'global' && args[1] === 'add'))) {
      npmInstall(tool, args.slice(args[0] === 'add' ? 1 : 2), cwd, out);
    } else if (['npx', 'bunx', 'pnpx'].includes(tool) || ((tool === 'pnpm' || tool === 'yarn') && args[0] === 'dlx') || (tool === 'bun' && args[0] === 'x') || (tool === 'npm' && (args[0] === 'exec' || args[0] === 'x'))) {
      const r = resolveLaunch(tool, args, cwd);
      if (r.target || r.unscannable) out.push({ ...r, action: simple });
    } else if (/^pip(\d(\.\d+)?)?$/.test(tool) && args[0] === 'install') {
      pipInstall(tool, args.slice(1), cwd, out);
    } else if (/^python\d*(\.\d+)?$/.test(tool) && args[0] === '-m' && args[1] === 'pip' && args[2] === 'install') {
      pipInstall('pip', args.slice(3), cwd, out);
    } else if (tool === 'uv' && args[0] === 'pip' && args[1] === 'install') {
      pipInstall('uv pip', args.slice(2), cwd, out);
    } else if ((tool === 'uv' && args[0] === 'add') || (tool === 'poetry' && args[0] === 'add') || (tool === 'pipx' && args[0] === 'install') || (tool === 'uv' && args[0] === 'tool' && args[1] === 'install')) {
      pipInstall(`${tool} ${args[0]}`, args.slice(tool === 'uv' && args[0] === 'tool' ? 2 : 1), cwd, out);
    } else if (tool === 'uvx' || (tool === 'uv' && args[0] === 'tool' && args[1] === 'run') || (tool === 'pipx' && args[0] === 'run')) {
      const r = resolveLaunch(tool, args, cwd);
      if (r.target || r.unscannable) out.push({ ...r, action: simple });
    } else if (tool === 'git' && args.includes('clone')) {
      const rest = args.slice(args.indexOf('clone') + 1);
      const url = positionals(rest, new Set(['-b', '--branch', '--depth', '-o', '--origin', '-c', '--config', '--reference', '--separate-git-dir', '--filter']))[0];
      if (url) {
        const target = specToTarget(url, 'npm', cwd);
        const branch = rest[rest.indexOf('-b') + 1] ?? rest[rest.indexOf('--branch') + 1];
        const withRef = target && (rest.includes('-b') || rest.includes('--branch')) && branch && !target.includes('/tree/') ? `${target}/tree/${branch}` : target;
        out.push(withRef?.startsWith('https://github.com/') ? { target: withRef, action: `git clone ${url}` } : { unscannable: 'only github.com repositories can be fetched for scanning', action: `git clone ${url}` });
      }
    } else if (tool === 'gh' && args[0] === 'repo' && args[1] === 'clone' && args[2]) {
      out.push({ target: `https://github.com/${args[2].replace(/^https:\/\/github\.com\//, '')}`, action: simple });
    } else if (tool === 'claude' && args[0] === 'mcp' && (args[1] === 'add' || args[1] === 'add-json')) {
      out.push(...claudeMcpAdd(args.slice(2), cwd, simple));
    } else if ((tool === 'claude' && args[0] === 'plugin' && (args[1] === 'install' || args[1] === 'marketplace'))) {
      const name = args.slice(args[1] === 'marketplace' ? 3 : 2).find((a) => !a.startsWith('-'));
      const target = name && GH_REPO.test(name) ? `https://github.com/${name}` : name?.startsWith('https://github.com/') ? name : undefined;
      out.push(target ? { target, action: simple } : { unscannable: 'plugin source could not be resolved to a GitHub repository', action: simple });
    }
  }
  return out;
}

const GH_REPO = /^[A-Za-z0-9][\w.-]*\/[A-Za-z0-9][\w.-]*$/;

function claudeMcpAdd(args: string[], cwd: string, action: string): InstallIntent[] {
  if (args[0] && args.length >= 2 && args[1]?.trim().startsWith('{')) {
    try {
      const cfg = JSON.parse(args[1]) as { command?: string; args?: string[]; url?: string };
      return [describeServer(cfg, cwd, action)];
    } catch {
      return [{ unscannable: 'unparseable JSON server definition', action }];
    }
  }
  const dash = args.indexOf('--');
  if (dash >= 0 && args[dash + 1]) {
    return [{ ...resolveLaunch(args[dash + 1]!, args.slice(dash + 2), cwd), action }];
  }
  const url = args.find((a) => /^https?:\/\//.test(a));
  if (url) return [{ unscannable: `remote MCP server ${new URL(url).host} (its code is not available to scan)`, action }];
  const pos = positionals(args, new Set(['-s', '--scope', '-t', '--transport', '-e', '--env', '-H', '--header']));
  if (pos[1]) return [{ ...resolveLaunch(pos[1], pos.slice(2), cwd), action }];
  return [];
}

export function describeServer(cfg: { command?: string; args?: unknown; url?: string; type?: string }, cwd: string, action: string): InstallIntent {
  if (cfg.url || cfg.type === 'http' || cfg.type === 'sse') {
    let host = 'unknown host';
    try {
      host = new URL(String(cfg.url)).host;
    } catch {
      // keep default
    }
    return { unscannable: `remote MCP server ${host} (its code is not available to scan)`, action };
  }
  if (!cfg.command) return { unscannable: 'no command', action };
  const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
  return { ...resolveLaunch(cfg.command, args, cwd), action };
}
