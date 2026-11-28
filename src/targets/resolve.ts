/** Classifies the user-supplied target string. Pure and synchronous except for the disk check. */
import { existsSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ScanError } from '../errors.js';

export type ParsedTarget =
  | { type: 'github'; owner: string; repo: string; /** Path segments after /tree/ or /blob/ (ref + optional subdir). */ rest: string[]; blob: boolean }
  | { type: 'local'; path: string }
  | { type: 'npm'; name: string; version?: string }
  | { type: 'pypi'; name: string; version?: string }
  /** Bare package name: try npm first, then PyPI. */
  | { type: 'registry-auto'; name: string; version?: string };

const GH_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})$/;
const NPM_NAME = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/i;
const PYPI_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;

function github(owner: string, repoRaw: string, rest: string[] = [], blob = false): ParsedTarget {
  const repo = repoRaw.replace(/\.git$/, '');
  if (!GH_NAME.test(owner) || !GH_NAME.test(repo)) throw new ScanError(`Not a valid GitHub repository: ${owner}/${repoRaw}`);
  return { type: 'github', owner, repo, rest: rest.filter(Boolean).map((s) => decodeURIComponent(s)), blob };
}

function splitVersion(spec: string, sep: '@' | '=='): { name: string; version?: string } {
  const idx = sep === '@' ? spec.lastIndexOf('@') : spec.indexOf('==');
  if (idx > 0) return { name: spec.slice(0, idx), version: spec.slice(idx + sep.length) || undefined };
  return { name: spec };
}

export function parseTarget(input: string, cwd = process.cwd()): ParsedTarget {
  const raw = input.trim();
  if (!raw) throw new ScanError('Empty target.');

  const url = /^https?:\/\//i.test(raw) ? safeUrl(raw) : undefined;
  if (url) {
    const host = url.hostname.toLowerCase().replace(/^www\./, '');
    const seg = url.pathname.split('/').filter(Boolean);
    if (host === 'github.com') {
      if (seg.length < 2) throw new ScanError(`GitHub URL must look like https://github.com/owner/repo: ${raw}`);
      const kind = seg[2];
      if (kind === 'tree' || kind === 'blob') return github(seg[0]!, seg[1]!, seg.slice(3), kind === 'blob');
      return github(seg[0]!, seg[1]!);
    }
    if (host === 'npmjs.com' && seg[0] === 'package' && seg[1]) {
      const name = seg[1].startsWith('@') && seg[2] ? `${seg[1]}/${seg[2]}` : seg[1];
      const vIdx = seg.indexOf('v');
      return npm(name, vIdx > 0 ? seg[vIdx + 1] : undefined);
    }
    if (host === 'pypi.org' && seg[0] === 'project' && seg[1]) return pypi(seg[1], seg[2]);
    throw new ScanError(`Unsupported URL (only github.com, npmjs.com and pypi.org are understood): ${raw}`);
  }

  let m: RegExpExecArray | null;
  if ((m = /^git@github\.com:([^/]+)\/(.+)$/.exec(raw)) !== null) return github(m[1]!, m[2]!);
  if ((m = /^github:([^/]+)\/([^/#]+)(?:#(.+))?$/i.exec(raw)) !== null) return github(m[1]!, m[2]!, m[3] ? [m[3]] : []);
  if (/^npm:/i.test(raw)) {
    const { name, version } = splitVersion(raw.slice(4), '@');
    return npm(name, version);
  }
  if (/^pypi:/i.test(raw)) {
    const { name, version } = splitVersion(raw.slice(5), '==');
    return pypi(name, version);
  }

  const expanded = raw === '~' || raw.startsWith('~/') ? path.join(os.homedir(), raw.slice(1)) : raw;
  const abs = path.resolve(cwd, expanded);
  if (existsSync(abs)) return { type: 'local', path: abs };
  if (/^(\.{1,2}[\\/]|[\\/]|~|[A-Za-z]:[\\/])/.test(raw) || /\.(md|json|txt|ya?ml|toml|js|ts|py)$/i.test(raw)) {
    throw new ScanError(`Path not found: ${abs}`);
  }

  const { name, version } = raw.includes('==') ? splitVersion(raw, '==') : splitVersion(raw, '@');
  if (name.startsWith('@')) return npm(name, version);
  if (NPM_NAME.test(name) || PYPI_NAME.test(name)) return { type: 'registry-auto', name, version };
  throw new ScanError(`Cannot interpret target "${raw}". Use a GitHub URL, a local path, npm:<name> or pypi:<name>.`);
}

function npm(name: string, version?: string): ParsedTarget {
  if (!NPM_NAME.test(name) || name.length > 214) throw new ScanError(`Not a valid npm package name: ${name}`);
  return { type: 'npm', name, version };
}

function pypi(name: string, version?: string): ParsedTarget {
  if (!PYPI_NAME.test(name)) throw new ScanError(`Not a valid PyPI project name: ${name}`);
  return { type: 'pypi', name, version };
}

function safeUrl(raw: string): URL {
  try {
    return new URL(raw);
  } catch {
    throw new ScanError(`Malformed URL: ${raw}`);
  }
}
