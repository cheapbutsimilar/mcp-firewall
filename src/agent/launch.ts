/**
 * Maps "how something is run or installed" to a scannable mcp-firewall target.
 * Used by the pre-install hook (shell commands) and by `audit` (MCP server configs).
 */
import { existsSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface Resolved {
  /** A target string accepted by scan(), when the code can be located. */
  target?: string;
  /** Why the code cannot be scanned (remote server, container image, module name ...). */
  unscannable?: string;
}

const NPM_RUNNERS = new Set(['npx', 'bunx', 'pnpx']);
const GH_SHORT = /^[A-Za-z0-9][\w.-]*\/[A-Za-z0-9][\w.-]*$/;

/** Converts an npm / pip package spec, URL or path to a scan target. */
export function specToTarget(spec: string, ecosystem: 'npm' | 'pypi', cwd: string): string | undefined {
  let s = spec.trim();
  if (!s || s.startsWith('-')) return undefined;
  const gh = /^(?:git\+)?(?:https?:\/\/|ssh:\/\/git@|git@)github\.com[/:]([^/\s]+)\/([^/#@\s]+?)(?:\.git)?(?:[#@]([^\s]+))?$/i.exec(s.replace(/^[\w.-]+\s*@\s*(?=git\+|https?:)/, ''));
  if (gh) return `https://github.com/${gh[1]}/${gh[2]}${gh[3] ? `/tree/${gh[3]}` : ''}`;
  const short = /^github:([^/\s]+)\/([^#\s]+?)(?:#(\S+))?$/i.exec(s);
  if (short) return `https://github.com/${short[1]}/${short[2]}${short[3] ? `/tree/${short[3]}` : ''}`;
  if (/^(file:|\.{0,2}\/|~\/|[A-Za-z]:\\)/.test(s) || s === '.' || s === '..') {
    s = s.replace(/^file:/, '');
    const abs = path.resolve(cwd, s.startsWith('~/') ? path.join(os.homedir(), s.slice(2)) : s);
    return existsSync(abs) ? abs : undefined;
  }
  if (/^[a-z][\w+.-]*:\/\//i.test(s)) return undefined; // other URLs: not a host we fetch from
  if (ecosystem === 'npm') {
    if (GH_SHORT.test(s) && !s.startsWith('@')) return `https://github.com/${s}`;
    if (!/^(@[\w.~-]+\/)?[\w.~-]+(@[^\s]*)?$/.test(s)) return undefined;
    return `npm:${s}`;
  }
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(?:==\s*([\w.!+-]+))?/.exec(s);
  if (!m) return undefined;
  // A local directory with the same name as the requirement wins only when it looks like a project.
  return `pypi:${m[1]}${m[3] ? `==${m[3]}` : ''}`;
}

/** Walks up from a script to the directory that defines the project it belongs to. */
export function projectRoot(file: string): string {
  const home = os.homedir();
  let dir = statSync(file).isDirectory() ? file : path.dirname(file);
  for (let i = 0; i < 6; i++) {
    if (['package.json', 'pyproject.toml', 'setup.py', 'SKILL.md', 'Cargo.toml', 'go.mod', '.claude-plugin'].some((m) => existsSync(path.join(dir, m)))) return dir;
    const parent = path.dirname(dir);
    if (parent === dir || parent === home || dir === home) break;
    dir = parent;
  }
  return file;
}

function firstPositional(args: string[], valueFlags: Set<string>): { index: number; value?: string } {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--') return { index: i + 1, value: args[i + 1] };
    if (valueFlags.has(a)) {
      i++;
      continue;
    }
    if (a.startsWith('-')) continue;
    return { index: i, value: a };
  }
  return { index: -1 };
}

/** Resolves an executable + arguments (an MCP server launch, or an `npx` / `uvx` invocation). */
export function resolveLaunch(command: string, args: string[], cwd: string): Resolved {
  const base = path.basename(command).replace(/\.(cmd|exe)$/i, '').toLowerCase();

  // pnpm dlx / yarn dlx / bun x behave like npx.
  if ((base === 'pnpm' || base === 'yarn') && args[0] === 'dlx') return resolveLaunch('npx', args.slice(1), cwd);
  if (base === 'bun' && args[0] === 'x') return resolveLaunch('npx', args.slice(1), cwd);
  if (base === 'npm' && (args[0] === 'exec' || args[0] === 'x')) return resolveLaunch('npx', args.slice(1), cwd);
  if (NPM_RUNNERS.has(base)) {
    // Only flags BEFORE the command belong to npx; later ones (`npx tsc -p .`) belong to the command.
    let pkg: string | undefined;
    let explicit = false;
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      if (a === '-p' || a === '--package') {
        pkg = args[++i];
        explicit = true;
        break;
      }
      if (a.startsWith('--package=')) {
        pkg = a.slice(10);
        explicit = true;
        break;
      }
      if (a === '-c' || a === '--call') return { unscannable: 'npx --call with an inline command' };
      if (a === '--') {
        pkg = args[i + 1];
        break;
      }
      if (a.startsWith('-')) continue;
      pkg = a;
      break;
    }
    if (!pkg) return { unscannable: 'npx without a package name' };
    // `npx tsc` inside a project runs the locally installed binary, not a registry package.
    const bin = pkg.replace(/^(@[^/]+\/)?([^@]+).*$/, '$2');
    if (!explicit && existsSync(path.join(cwd, 'node_modules', '.bin', bin))) return {};
    const target = specToTarget(pkg, 'npm', cwd);
    return target ? { target } : { unscannable: `cannot resolve npx package "${pkg}"` };
  }
  if (base === 'uvx' || (base === 'uv' && args[0] === 'tool' && args[1] === 'run') || (base === 'pipx' && args[0] === 'run')) {
    const rest = base === 'uvx' ? args : args.slice(2);
    const fromIdx = rest.findIndex((a) => a === '--from' || a === '--spec');
    const spec = fromIdx >= 0 ? rest[fromIdx + 1] : rest.find((a) => a.startsWith('--from='))?.slice(7) ?? firstPositional(rest, new Set(['--python', '-p', '--with', '--index-url', '--index', '-w'])).value;
    if (!spec) return { unscannable: 'uvx without a package name' };
    const target = specToTarget(spec, 'pypi', cwd);
    return target ? { target } : { unscannable: `cannot resolve package "${spec}"` };
  }
  if (base === 'docker' || base === 'podman' || base === 'nerdctl') {
    const image = args.slice(1).filter((a) => !a.startsWith('-')).pop();
    return { unscannable: `container image${image ? ` ${image}` : ''} (images are not scanned)` };
  }
  if (/^(node|bun|deno|tsx|ts-node|python\d*(\.\d+)?|py|ruby|perl|php|sh|bash|zsh|pwsh|powershell)$/.test(base)) {
    const valueFlags = new Set(['-r', '--require', '--import', '--loader', '-W', '-X', '--env-file']);
    if (args.includes('-m')) {
      const mod = args[args.indexOf('-m') + 1];
      return { unscannable: `Python module ${mod ?? ''} (installed environment is not scanned; scan the package with pypi:<name>)` };
    }
    if (args.some((a) => a === '-e' || a === '-c' || a === '--eval')) return { unscannable: 'inline code passed on the command line' };
    let script = firstPositional(args, valueFlags).value;
    if (base === 'deno' && script === 'run') script = firstPositional(args.slice(1), valueFlags).value;
    if (!script) return { unscannable: `${base} without a script` };
    if (/^(npm|jsr):/.test(script)) return { target: script.startsWith('npm:') ? script : undefined, unscannable: script.startsWith('jsr:') ? 'jsr package' : undefined };
    const abs = path.resolve(cwd, script.startsWith('~/') ? path.join(os.homedir(), script.slice(2)) : script);
    return existsSync(abs) ? { target: projectRoot(abs) } : { unscannable: `script not found: ${script}` };
  }
  // A direct path to an executable or script.
  if (command.includes('/') || command.includes('\\')) {
    const abs = path.resolve(cwd, command.startsWith('~/') ? path.join(os.homedir(), command.slice(2)) : command);
    return existsSync(abs) ? { target: projectRoot(abs) } : { unscannable: `executable not found: ${command}` };
  }
  return { unscannable: `globally installed command "${command}" (cannot locate its source)` };
}
