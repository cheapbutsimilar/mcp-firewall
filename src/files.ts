/** Read-only file collection and classification. Nothing here ever executes target content. */
import { lstat, open, readdir } from 'node:fs/promises';
import path from 'node:path';
import type { FileKind, ScanFile } from './types.js';

export const LIMITS = {
  maxFiles: 5000,
  /** Text beyond this many bytes per file is not analysed. */
  maxFileBytes: 2 * 1024 * 1024,
  maxTotalBytes: 80 * 1024 * 1024,
};

const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', '__pycache__', '.hg', '.svn', '.tox', '.mypy_cache']);

const LOCK_FILES = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb',
  'cargo.lock', 'poetry.lock', 'uv.lock', 'pipfile.lock', 'composer.lock', 'gemfile.lock', 'go.sum', 'flake.lock',
]);

const AGENT_DOC_NAMES = new Set([
  'skill.md', 'agents.md', 'agent.md', 'claude.md', 'gemini.md', '.cursorrules', '.windsurfrules', '.clinerules',
  'copilot-instructions.md', 'llms.txt', 'llms-full.txt',
]);

const MANIFEST_NAMES = new Set([
  'package.json', 'setup.py', 'setup.cfg', 'pyproject.toml', 'cargo.toml', 'build.rs', 'pipfile', 'go.mod',
]);

const CODE_EXT = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.py', '.pyw', '.rb', '.go', '.rs', '.java', '.kt',
  '.php', '.pl', '.lua', '.cs', '.swift', '.c', '.cc', '.cpp', '.h', '.hpp', '.vue', '.svelte', '.html', '.htm',
]);
const SHELL_EXT = new Set(['.sh', '.bash', '.zsh', '.fish', '.ksh', '.ps1', '.psm1', '.bat', '.cmd', '.mk']);
const SHELL_NAMES = new Set(['makefile', 'gnumakefile', 'dockerfile', 'justfile', 'containerfile', 'rakefile', 'procfile']);
const MARKDOWN_EXT = new Set(['.md', '.mdx', '.mdc', '.markdown', '.txt', '.rst', '.adoc']);
/** Extension-less prose files (package metadata, licences). */
const DOC_NAMES = new Set(['pkg-info', 'metadata', 'readme', 'license', 'licence', 'copying', 'notice', 'authors', 'changelog', 'changes', 'history']);
const CONFIG_EXT = new Set(['.json', '.jsonc', '.json5', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.conf', '.xml', '.env']);

function isAgentDocPath(posixPath: string, base: string, ext: string): boolean {
  if (AGENT_DOC_NAMES.has(base)) return true;
  if (ext === '.mdc') return true;
  if (!MARKDOWN_EXT.has(ext)) return false;
  return /(^|\/)(\.claude|\.cursor|\.codex|\.gemini|\.windsurf|\.github\/instructions|skills|commands|agents|prompts|rules)\//i.test(posixPath);
}

export function classify(posixPath: string, head: Buffer, isBinary: boolean): { kind: FileKind; isAgentDoc: boolean } {
  const base = path.posix.basename(posixPath).toLowerCase();
  const ext = path.posix.extname(base);
  if (isBinary) return { kind: 'binary', isAgentDoc: false };
  if (LOCK_FILES.has(base) || ext === '.map') return { kind: 'lock', isAgentDoc: false };
  const isAgentDoc = isAgentDocPath(posixPath, base, ext);
  if (/(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(posixPath) || /(^|\/)(\.gitlab-ci|azure-pipelines|bitbucket-pipelines)\.ya?ml$/i.test(posixPath)) {
    return { kind: 'workflow', isAgentDoc };
  }
  if (MANIFEST_NAMES.has(base) || /^requirements[\w.-]*\.txt$/.test(base)) return { kind: 'manifest', isAgentDoc };
  if (isAgentDoc || MARKDOWN_EXT.has(ext) || DOC_NAMES.has(base)) return { kind: 'markdown', isAgentDoc };
  if (SHELL_EXT.has(ext) || SHELL_NAMES.has(base)) return { kind: 'shell', isAgentDoc };
  if (CODE_EXT.has(ext)) return { kind: 'code', isAgentDoc };
  if (CONFIG_EXT.has(ext) || base.startsWith('.env')) return { kind: 'config', isAgentDoc };
  const first = head.subarray(0, 64).toString('latin1');
  if (first.startsWith('#!')) {
    return { kind: /\b(node|python\d?|ruby|perl|deno|bun)\b/.test(first.split('\n')[0] ?? '') ? 'code' : 'shell', isAgentDoc };
  }
  return { kind: 'other', isAgentDoc };
}

function looksBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 8192);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

/** Builds a ScanFile from in-memory data. Used by the loader and by tests. */
export function makeFile(relPath: string, data: string | Buffer): ScanFile {
  const posixPath = relPath.split(path.sep).join('/').replace(/^\.\//, '');
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  const binary = looksBinary(buf);
  const head = buf.subarray(0, 4096);
  const { kind, isAgentDoc } = classify(posixPath, head, binary);
  const truncated = buf.length > LIMITS.maxFileBytes;
  let content = '';
  if (!binary) {
    content = buf.subarray(0, LIMITS.maxFileBytes).toString('utf8');
    // A BOM at the very start of a file is legitimate; drop it so it is not flagged.
    if (content.charCodeAt(0) === 0xfeff) content = content.slice(1);
  }
  const base = path.posix.basename(posixPath).toLowerCase();
  return {
    path: posixPath,
    base,
    ext: path.posix.extname(base),
    kind,
    isAgentDoc,
    content,
    lines: content === '' ? [] : content.split(/\r?\n/),
    size: buf.length,
    head,
    truncated,
  };
}

async function readCapped(absPath: string, size: number): Promise<Buffer> {
  // Read one byte past the limit so makeFile() can tell the file was truncated.
  const want = Math.min(size, LIMITS.maxFileBytes + 1);
  const handle = await open(absPath, 'r');
  try {
    const buf = Buffer.alloc(want);
    const { bytesRead } = await handle.read(buf, 0, want, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    await handle.close();
  }
}

export interface LoadResult {
  files: ScanFile[];
  notes: string[];
}

/** Recursively loads a directory. Symlinks are never followed. */
export async function loadDirectory(root: string): Promise<LoadResult> {
  const files: ScanFile[] = [];
  const notes: string[] = [];
  let total = 0;
  let symlinks = 0;
  let capped = false;

  async function walk(dir: string): Promise<void> {
    if (capped) return;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (capped) return;
      const abs = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        symlinks++;
        continue;
      }
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) await walk(abs);
        continue;
      }
      if (!entry.isFile()) continue;
      if (files.length >= LIMITS.maxFiles || total >= LIMITS.maxTotalBytes) {
        capped = true;
        return;
      }
      try {
        const st = await lstat(abs);
        const buf = await readCapped(abs, st.size);
        const file = makeFile(path.relative(root, abs), buf);
        file.size = st.size;
        file.truncated = st.size > LIMITS.maxFileBytes;
        total += buf.length;
        files.push(file);
      } catch {
        notes.push(`Could not read ${path.relative(root, abs)}; skipped.`);
      }
    }
  }

  await walk(root);
  if (capped) notes.push(`Scan limit reached (${LIMITS.maxFiles} files / ${LIMITS.maxTotalBytes >> 20} MB); remaining files were NOT analysed.`);
  if (symlinks > 0) notes.push(`${symlinks} symbolic link(s) were not followed.`);
  const truncated = files.filter((f) => f.truncated && f.kind !== 'binary').length;
  if (truncated > 0) notes.push(`${truncated} file(s) exceeded ${LIMITS.maxFileBytes >> 20} MB; only the first part was analysed.`);
  return { files, notes };
}

/**
 * Loads one file. `displayPath` is the path the file is known by (relative path, or the path
 * inside a repository); it is kept so directory context such as `.claude/commands/` still
 * drives classification exactly as it does in a directory scan.
 */
export async function loadSingleFile(absPath: string, displayPath?: string): Promise<LoadResult> {
  const st = await lstat(absPath);
  const buf = await readCapped(absPath, st.size);
  const file = makeFile(contextPath(displayPath ?? absPath), buf);
  file.size = st.size;
  return { files: [file], notes: [] };
}

/** Normalises a single-file path for classification and reporting, keeping its directories. */
export function contextPath(p: string, cwd = process.cwd()): string {
  let out = p;
  if (path.isAbsolute(p)) {
    const rel = path.relative(cwd, p);
    // Inside the working directory: report it relative. Outside: keep the full path as context.
    out = rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel) ? rel : p;
  }
  const posix = out.split(path.sep).join('/').replace(/\\/g, '/').replace(/^[A-Za-z]:/, '').replace(/^(\.\/)+/, '').replace(/^\/+/, '');
  return posix || path.basename(p);
}

// ---- predicates shared by rule definitions ----

export const isText = (f: ScanFile): boolean => f.kind !== 'binary' && f.kind !== 'lock';
export const isDoc = (f: ScanFile): boolean => f.kind === 'markdown';
/** Files whose content can end up being executed (code, scripts, build and CI definitions). */
export const isExecutable = (f: ScanFile): boolean =>
  f.kind === 'code' || f.kind === 'shell' || f.kind === 'workflow' || f.kind === 'manifest';
export const isJs = (f: ScanFile): boolean => /^\.(js|mjs|cjs|jsx|ts|mts|cts|tsx|vue|svelte|html|htm)$/.test(f.ext);
export const isPython = (f: ScanFile): boolean => f.ext === '.py' || f.ext === '.pyw';
